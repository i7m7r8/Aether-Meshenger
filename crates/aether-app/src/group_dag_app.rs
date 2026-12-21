//! slice3: app wiring for the conversation DAG + swarm.
//!
//! Honest status: **dual-write for delivery, DAG-authoritative
//! for provable history**. The live group fan-out
//! (`send_group_text_message` / `handle_group_message_frame`)
//! stays authoritative for delivery until two-device proof;
//! alongside it, every group send appends a signed DAG commit
//! (bodies over the inline cap commit by hash reference, see
//! `DagEvent::MessageRef`), peers exchange heads on connect /
//! group-key receipt (clone-on-join), missing pages sync over
//! group-key-sealed frames, and commits persist in the
//! encrypted store. On every merge, [`reconcile_history`]
//! materialises projected messages this replica missed live
//! (late joiner / offline catch-up), applies DAG tombstones
//! and edits to mapped live rows, and verifies live large
//! bodies against their signed hash reference — the parts the
//! DAG can prove. It never materialises hash-referenced
//! bodies (no body to show), own messages (the live row is
//! authoritative), or anything while a disappearing timer is
//! set (history must not resurrect expiring messages), and it
//! does not bump unread or notify: cloned history is not new
//! mail. A member who has not cloned the genesis yet cannot
//! author DAG commits (only the owner can sign genesis) —
//! their live messages still flow, and the DAG catches up by
//! sync.
//!
//! 1:1 blocker (exact): the DAG core supports
//! `ConversationMode::OneToOne`, but app wiring needs hooks
//! outside this module — a dual-write call in the direct
//! send/receive path in `lib.rs`, a ratchet-sealed sync frame
//! kind (this module's frames are group-key sealed, and a 1:1
//! chat has no group key), and a genesis-agreement rule so
//! both sides do not create conflicting geneses for the same
//! direct conversation. Until those land, direct chats have
//! no DAG; nothing here pretends otherwise.
//!
//! DAG epoch-key binding: membership hooks are split into
//! record (append the DAG membership commit, return the
//! post-change `epoch_binding`) and announce (heads
//! exchange) so `lib.rs` can rotate/distribute the group
//! key *between* them, deriving the new epoch's usable key
//! via `derive_epoch_key` under exactly that binding.
//! The binding is pinned per epoch in the group session;
//! later DAG sync changing the ancestry never re-derives
//! mid-epoch. No DAG yet (genesis not cloned) returns
//! `None` and the epoch stays legacy raw-key — honest
//! fallback, never a guessed binding.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use aether_crypto::HybridVerifyingKey;
use aether_messaging::conversation_dag::{
    BodyRef, Commit, ConversationDag, ConversationMode, DagEvent, DagRole, DagState,
    MAX_BODY_BYTES, MAX_REFERENCED_BODY_BYTES, body_ref_for, load_dag, persist_dag_meta,
    persist_new_commits, verify_body_ref,
};
use aether_messaging::group::EpochKeyBinding;
use aether_messaging::swarm_transport::{
    LEASE_MAX_MILLIS, MobileLease, SwarmAction, SwarmFrame, SwarmNode,
};
use aether_p2p::MemberId;
use aether_store::MessageRecord;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, conversation_record, hex_decode, hex_encode, now_millis, peer_is_group_member,
};

/// Wire kind for group-key-sealed DAG/swarm sync frames.
pub(crate) const DAG_SYNC_KIND: &str = "aether-dag-sync-v1";
/// Checkpoint+prune once a DAG grows past this many commits.
const CHECKPOINT_AT_COMMITS: usize = 2_000;
/// Tick throttle for swarm maintenance.
const TICK_EVERY_MILLIS: u64 = 5_000;
/// Heads-exchange throttle per (group, peer).
const HELLO_EVERY_MILLIS: u64 = 30_000;

#[derive(Serialize, Deserialize)]
struct DagSyncOuter {
    kind: String,
    epoch: u32,
    ciphertext_hex: String,
}

#[derive(Serialize, Deserialize)]
struct DagSyncInner {
    sender: String,
    frame: SwarmFrame,
}

struct GroupDag {
    node: SwarmNode,
    /// slice3 completion: actions `append_local` returned
    /// (persist + offers to connected peers), queued instead
    /// of discarded and drained by `drain_pending`.
    pending_actions: Vec<SwarmAction>,
    persisted: HashSet<String>,
    /// Live message id -> DAG commit id (reply anchoring).
    msg_map: HashMap<String, String>,
    last_hello: HashMap<String, u64>,
    lease_issued: bool,
}

fn registry() -> &'static Mutex<HashMap<String, GroupDag>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, GroupDag>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_tick() -> &'static Mutex<u64> {
    static LAST: OnceLock<Mutex<u64>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(0))
}

/// Swarm member id for a peer id: the 32 endpoint bytes when the
/// id is hex (the normal case), else a deterministic expansion
/// (topology only; never an identity proof).
pub(crate) fn member_id(peer_id: &str) -> MemberId {
    if let Ok(bytes) = hex_decode(peer_id)
        && bytes.len() == 32
    {
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        return id;
    }
    let mut id = [0u8; 32];
    let mut state: u64 = 0xcbf2_9ce4_8422_2325;
    for (index, slot) in id.iter_mut().enumerate() {
        for byte in peer_id.bytes() {
            state ^= u64::from(byte).wrapping_add(index as u64);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
        }
        *slot = (state >> 32) as u8;
    }
    id
}

fn my_author_id(state: &AppState) -> String {
    state.session.canonical_identity(&state.local_peer_id)
}

/// Key resolver for DAG validation: own identity, else the
/// session's known signing key for the author or any of their
/// known devices in this group. Unknown authors are rejected by
/// the DAG core, never trusted from the commit itself.
fn resolver(
    state: &AppState,
    group_id: Uuid,
) -> impl Fn(&str) -> Option<HybridVerifyingKey> + use<> {
    let session = state.session.clone();
    let me = my_author_id(state);
    let my_key = state
        .identity
        .identity()
        .ok()
        .map(|identity| identity.signing_public());
    let members = state.session.group_members(group_id).unwrap_or_default();
    move |author: &str| {
        if author == me {
            return my_key.clone();
        }
        if let Ok(key) = session.peer_signing_public(author) {
            return Some(key);
        }
        // Author is a canonical identity; the session may key
        // the signing public by device id.
        members
            .iter()
            .filter(|device| session.canonical_identity(device) == author)
            .find_map(|device| session.peer_signing_public(device).ok())
    }
}

/// slice3 P0-4: checkpoint-root trust anchor from *outside*
/// the snapshot — the live group record's owner+admins, which
/// arrived via the gated group-key frame. A checkpoint signer
/// outside this set can never seed a pruned/cloned DAG.
fn trusted_checkpoint_signers(
    state: &AppState,
    group_id: Uuid,
) -> std::collections::BTreeSet<String> {
    let mut trusted = std::collections::BTreeSet::new();
    if let Ok(Some(record)) = state.store.get_group_record(&group_id.to_string()) {
        if let Some(owner) = record.owner_id {
            trusted.insert(state.session.canonical_identity(&owner));
            trusted.insert(owner);
        }
        for admin in record.admins {
            trusted.insert(state.session.canonical_identity(&admin));
            trusted.insert(admin);
        }
    }
    trusted
}

fn sign_closure(state: &AppState) -> Option<impl Fn(&[u8]) -> aether_crypto::HybridSignature> {
    let identity = state.identity.identity().ok()?;
    Some(move |bytes: &[u8]| identity.sign(bytes))
}

/// Load (or create an empty) registry entry for a group.
/// With `bootstrap`, an owner with no DAG yet creates genesis +
/// invites for current members — the only way a DAG can start,
/// since genesis is owner-signed.
fn ensure(state: &AppState, group_id: Uuid, bootstrap: bool) -> bool {
    let key = group_id.to_string();
    {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains_key(&key) {
            return true;
        }
    }
    // Load persisted DAG outside the registry lock.
    let meta = state.store.get_dag_meta(&key).ok().flatten();
    let (mut dag, persisted) = match &meta {
        Some(meta) if !meta.dag_conversation_id.is_empty() => {
            match load_dag(
                &state.store,
                &meta.dag_conversation_id,
                &resolver(state, group_id),
                &trusted_checkpoint_signers(state, group_id),
            ) {
                Ok((dag, report)) => {
                    if !report.rejected.is_empty() {
                        warn!(
                            "dag load for {group_id}: {} loaded, {} rejected",
                            report.loaded,
                            report.rejected.len()
                        );
                    }
                    let persisted: HashSet<String> =
                        dag.linearized().iter().map(|c| c.id()).collect();
                    (dag, persisted)
                }
                Err(e) => {
                    warn!("dag load for {group_id} failed: {e}");
                    (ConversationDag::new(), HashSet::new())
                }
            }
        }
        _ => (ConversationDag::new(), HashSet::new()),
    };
    let msg_map: HashMap<String, String> = state
        .store
        .get_app_state(&format!("dag-msg-map:{key}"))
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut node = SwarmNode::new(member_id(&state.local_peer_id), std::mem::take(&mut dag));
    node.trusted_checkpoint_signers = trusted_checkpoint_signers(state, group_id);
    let mut entry = GroupDag {
        node,
        pending_actions: Vec::new(),
        persisted,
        msg_map,
        last_hello: HashMap::new(),
        lease_issued: false,
    };
    if entry.node.dag.is_empty() && bootstrap {
        bootstrap_genesis(state, group_id, &mut entry);
    }
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard.entry(key).or_insert(entry);
    true
}

/// Owner-only genesis + invites for the current roster.
fn bootstrap_genesis(state: &AppState, group_id: Uuid, entry: &mut GroupDag) {
    let record = state
        .store
        .get_group_record(&group_id.to_string())
        .ok()
        .flatten();
    let owner = record.as_ref().and_then(|r| r.owner_id.clone());
    let me = my_author_id(state);
    if owner.as_deref() != Some(me.as_str())
        && owner.as_deref() != Some(state.local_peer_id.as_str())
    {
        return; // Not the owner: clone from a member instead.
    }
    let Some(sign) = sign_closure(state) else {
        return;
    };
    let title =
        conversation_record(state, group_id).map_or_else(|| "Group".to_string(), |r| r.title);
    let mode = if record.as_ref().is_some_and(|r| r.is_channel) {
        ConversationMode::Feed
    } else {
        ConversationMode::AdminInvites
    };
    let genesis = Commit::sign_by(
        String::new(),
        Vec::new(),
        me.clone(),
        state.local_peer_id.clone(),
        0,
        now_millis(),
        DagEvent::Genesis {
            title,
            mode,
            permissions: mode.default_permissions(),
        },
        &sign,
    );
    let resolve = resolver(state, group_id);
    if entry.node.dag.insert(genesis, &resolve).is_err() {
        return;
    }
    let members = state.session.group_members(group_id).unwrap_or_default();
    for member in members {
        let peer = state.session.canonical_identity(&member);
        if peer == me {
            continue;
        }
        append_event(state, group_id, entry, DagEvent::Invite { peer });
    }
    persist(state, group_id, entry);
    info!(
        "dag genesis created for group {group_id} ({})",
        mode.as_str()
    );
}

/// Append a locally-authored event; returns the commit id.
fn append_event(
    state: &AppState,
    group_id: Uuid,
    entry: &mut GroupDag,
    event: DagEvent,
) -> Option<String> {
    let sign = sign_closure(state)?;
    let parents = entry.node.dag.heads();
    if parents.is_empty() {
        return None;
    }
    let commit = Commit::sign_by(
        entry
            .node
            .dag
            .conversation_id()
            .unwrap_or_default()
            .to_string(),
        parents.clone(),
        my_author_id(state),
        state.local_peer_id.clone(),
        entry.node.dag.next_lamport(&parents),
        now_millis(),
        event,
        &sign,
    );
    let id = commit.id();
    match entry.node.append_local(commit, &resolver(state, group_id)) {
        Ok(actions) => {
            // slice3 completion: never discard swarm actions.
            // Callers persist + broadcast_offer after appending
            // (drain_pending with offers covered), and tick
            // drains anything a caller path missed.
            entry.pending_actions.extend(actions);
            Some(id)
        }
        Err(e) => {
            warn!("dag append for {group_id} refused: {e}");
            None
        }
    }
}

fn persist(state: &AppState, group_id: Uuid, entry: &mut GroupDag) {
    if let Err(e) = persist_new_commits(&state.store, &entry.node.dag, &mut entry.persisted) {
        warn!("dag persist for {group_id} failed: {e}");
        return;
    }
    let clone_total = entry
        .node
        .clone_total
        .map_or(0, |total| u64::try_from(total).unwrap_or(u64::MAX));
    if let Err(e) = persist_dag_meta(
        &state.store,
        &group_id.to_string(),
        &entry.node.dag,
        clone_total,
        now_millis(),
    ) {
        warn!("dag meta persist for {group_id} failed: {e}");
    }
}

/// Current DAG membership-ancestry binding for epoch-key
/// derivation, or `None` when no DAG is held yet (genesis
/// not cloned and we are not the owner who can bootstrap
/// it): the caller then rotates legacy raw-key.
pub(crate) fn epoch_key_binding(state: &AppState, group_id: Uuid) -> Option<EpochKeyBinding> {
    ensure(state, group_id, true);
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let entry = guard.get(&group_id.to_string())?;
    let dag_id = entry.node.dag.conversation_id()?.to_string();
    let (_, binding) = entry.node.dag.epoch_binding();
    EpochKeyBinding::new(dag_id, binding)
}

fn save_msg_map(state: &AppState, group_id: Uuid, entry: &GroupDag) {
    if let Err(e) = state
        .store
        .put_app_state(&format!("dag-msg-map:{group_id}"), &entry.msg_map)
    {
        warn!("dag msg-map persist for {group_id} failed: {e}");
    }
}

/// Seal and send one swarm frame to a peer under the group key.
fn send_frame(state: &AppState, group_id: Uuid, peer_id: &str, frame: SwarmFrame) -> bool {
    let Some(addr) = state.peer_addr(peer_id) else {
        return false;
    };
    let inner = DagSyncInner {
        sender: state.local_peer_id.clone(),
        frame,
    };
    let Ok(json) = serde_json::to_vec(&inner) else {
        return false;
    };
    let Ok((epoch, ciphertext)) = state.session.encrypt_group_message(group_id, &json) else {
        return false;
    };
    let outer = DagSyncOuter {
        kind: DAG_SYNC_KIND.to_string(),
        epoch,
        ciphertext_hex: hex_encode(&ciphertext),
    };
    let Ok(bytes) = serde_json::to_vec(&outer) else {
        return false;
    };
    // slice2: swarm DAG sync purpose.
    state.send_envelope_with(
        &addr,
        &bytes,
        aether_p2p::ChannelPurpose::SwarmSync,
        aether_p2p::DialIntent::Background,
    )
}

fn peer_for_member(state: &AppState, group_id: Uuid, member: MemberId) -> Option<String> {
    let members = state.session.group_members(group_id).unwrap_or_default();
    peer_id_for_member(member, &members, &state.local_peer_id)
}

/// slice3 completion: resolve a swarm member id to a peer id.
/// Roster first (canonical/device ids), then the hex endpoint
/// form: member ids *are* the 32 endpoint bytes for hex peer
/// ids, so a gossip-learned member outside the roster list is
/// still dialable by its hex form (`send_frame` still requires
/// a known address + group key, so a bogus expansion-derived
/// id simply fails to send). Before this, gossip-discovered
/// members were silently unreachable.
fn peer_id_for_member(member: MemberId, roster: &[String], me: &str) -> Option<String> {
    if member == member_id(me) {
        return Some(me.to_string());
    }
    if let Some(peer) = roster.iter().find(|peer| member_id(peer) == member) {
        return Some(peer.clone());
    }
    Some(hex_encode(&member))
}

/// slice3 completion: execute queued `append_local` actions.
/// With `offers_covered`, offer sends are dropped because the
/// caller is about to `broadcast_offer` to every member
/// (a superset of the connected peers); persist and any other
/// action always execute.
fn drain_pending(state: &AppState, group_id: Uuid, offers_covered: bool) {
    let actions = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(&group_id.to_string()) {
            Some(entry) => std::mem::take(&mut entry.pending_actions),
            None => Vec::new(),
        }
    };
    let actions: Vec<SwarmAction> = actions
        .into_iter()
        .filter(|action| {
            !(offers_covered && matches!(action, SwarmAction::Send(_, SwarmFrame::Offer { .. })))
        })
        .collect();
    if !actions.is_empty() {
        execute_actions(state, group_id, actions);
    }
}

/// Execute swarm actions: send/dial/drop/notify/lease/persist.
/// Dial = send our Hello (the envelope send dials); Drop = stop
/// maintaining the peer (no connection-close API exists in the
/// node layer today — stated honestly, the pooled connection
/// idles out on its own).
fn execute_actions(state: &AppState, group_id: Uuid, actions: Vec<SwarmAction>) {
    for action in actions {
        match action {
            SwarmAction::Send(member, frame) => {
                // Never send to ourselves; a failed send arms
                // maintainer backoff instead of retrying every
                // tick against a peer we cannot reach/key.
                if member != member_id(&state.local_peer_id)
                    && let Some(peer) = peer_for_member(state, group_id, member)
                    && !send_frame(state, group_id, &peer, frame)
                {
                    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = guard.get_mut(&group_id.to_string()) {
                        entry
                            .node
                            .maintainer
                            .mark_disconnected(&member, true, now_millis());
                    }
                }
            }
            SwarmAction::Dial(member) => {
                if member != member_id(&state.local_peer_id)
                    && let Some(peer) = peer_for_member(state, group_id, member)
                {
                    let hello = {
                        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
                        guard
                            .get(&group_id.to_string())
                            .map(|entry| entry.node.hello(None))
                    };
                    let sent = hello.is_some_and(|hello| send_frame(state, group_id, &peer, hello));
                    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = guard.get_mut(&group_id.to_string()) {
                        if sent {
                            entry.node.maintainer.mark_connected(member, now_millis());
                        } else {
                            // slice3 completion: dial failure
                            // backs off (was: silent re-dial
                            // every tick, no backoff ever).
                            entry
                                .node
                                .maintainer
                                .mark_disconnected(&member, true, now_millis());
                        }
                    }
                }
            }
            SwarmAction::Drop(member) => {
                let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&group_id.to_string()) {
                    entry
                        .node
                        .maintainer
                        .mark_disconnected(&member, false, now_millis());
                }
            }
            SwarmAction::NotifyMobile(member) => {
                // Wake attempt: a sealed Wake frame dials the
                // member if we have an address; push wakeup is
                // the existing push layer's job, not duplicated.
                if let Some(peer) = peer_for_member(state, group_id, member)
                    && peer != state.local_peer_id
                {
                    send_frame(state, group_id, &peer, SwarmFrame::Wake { device: member });
                }
            }
            SwarmAction::Merged(report) => {
                if report.inserted > 0 {
                    info!(
                        "dag sync {group_id}: +{} commits ({} dup, {} rejected)",
                        report.inserted,
                        report.duplicates,
                        report.rejected.len()
                    );
                    // slice3 completion: DAG-authoritative
                    // history reconcile (materialise missed
                    // messages, tombstones, edits, large-body
                    // verification) on every merge.
                    reconcile_history(state, group_id);
                }
            }
            SwarmAction::RenewLease => renew_lease(state, group_id),
            SwarmAction::Persist => {
                let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&group_id.to_string()) {
                    persist(state, group_id, entry);
                }
            }
        }
    }
}

fn renew_lease(state: &AppState, group_id: Uuid) {
    let Some(sign) = sign_closure(state) else {
        return;
    };
    let now = now_millis();
    let lease = MobileLease::sign_by(
        my_author_id(state),
        member_id(&state.local_peer_id),
        now,
        now.saturating_add(LEASE_MAX_MILLIS),
        &sign,
    );
    let actions = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(&group_id.to_string()) {
            Some(entry) => {
                entry.lease_issued = true;
                entry.node.set_own_lease(lease)
            }
            None => Vec::new(),
        }
    };
    execute_actions(state, group_id, actions);
}

/// Broadcast our heads offer to members we can dial.
fn broadcast_offer(state: &AppState, group_id: Uuid) {
    drain_pending(state, group_id, true);
    let (offer, members) = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get(&group_id.to_string()) else {
            return;
        };
        (
            entry.node.dag.offer(),
            state.session.group_members(group_id).unwrap_or_default(),
        )
    };
    for member in members {
        if member != state.local_peer_id {
            send_frame(
                state,
                group_id,
                &member,
                SwarmFrame::Offer {
                    offer: offer.clone(),
                },
            );
        }
    }
}

/// Heads exchange with one peer (connect / key receipt / clone).
fn hello_peer(state: &AppState, group_id: Uuid, peer_id: &str, force: bool) {
    ensure(state, group_id, true);
    let now = now_millis();
    let frames = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(&group_id.to_string()) else {
            return;
        };
        let last = entry.last_hello.get(peer_id).copied().unwrap_or(0);
        if !force && now.saturating_sub(last) < HELLO_EVERY_MILLIS {
            return;
        }
        entry.last_hello.insert(peer_id.to_string(), now);
        entry.node.maintainer.learn(member_id(peer_id), false, now);
        let mut frames = vec![entry.node.hello(None)];
        // Always request: the peer answers with exactly the
        // page we lack (empty when caught up is suppressed by
        // their missing_for only when heads match; a redundant
        // request costs one small frame, throttled above).
        frames.push(SwarmFrame::Request {
            heads: entry.node.dag.heads(),
        });
        frames
    };
    let mut sent_any = false;
    for frame in frames {
        sent_any |= send_frame(state, group_id, peer_id, frame);
    }
    {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&group_id.to_string()) {
            if sent_any {
                entry
                    .node
                    .maintainer
                    .mark_connected(member_id(peer_id), now_millis());
            } else {
                entry
                    .node
                    .maintainer
                    .mark_disconnected(&member_id(peer_id), true, now_millis());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Hooks called from lib.rs (slice3 markers there)
// ---------------------------------------------------------------------------

/// Group/channel created locally, record half: owner
/// genesis + invites, returning the binding the epoch-0
/// key must be bound to before first distribution.
pub(crate) fn record_group_created(state: &AppState, group_id: Uuid) -> Option<EpochKeyBinding> {
    ensure(state, group_id, true);
    epoch_key_binding(state, group_id)
}

/// Group/channel created locally, announce half: heads
/// offer broadcast (sealed under the distributed key).
pub(crate) fn announce_group_created(state: &AppState, group_id: Uuid) {
    broadcast_offer(state, group_id);
}

/// Member added, record half (before key rotation): DAG
/// invite (unban first when banned), returning the
/// post-add binding the rotated epoch key derives under.
pub(crate) fn record_member_added(
    state: &AppState,
    group_id: Uuid,
    member_id_str: &str,
) -> Option<EpochKeyBinding> {
    ensure(state, group_id, true);
    let peer = state.session.canonical_identity(member_id_str);
    {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&group_id.to_string())
            && !entry.node.dag.is_empty()
        {
            match entry.node.dag.state().role(&peer) {
                Some(DagRole::Banned) => {
                    append_event(
                        state,
                        group_id,
                        entry,
                        DagEvent::Unban { peer: peer.clone() },
                    );
                    append_event(state, group_id, entry, DagEvent::Invite { peer });
                }
                None | Some(DagRole::Left) => {
                    append_event(state, group_id, entry, DagEvent::Invite { peer });
                }
                _ => {}
            }
            persist(state, group_id, entry);
        }
    }
    epoch_key_binding(state, group_id)
}

/// Member added, announce half (after rotation +
/// distribution): heads exchange for clone.
pub(crate) fn announce_member_added(state: &AppState, group_id: Uuid, member_id_str: &str) {
    broadcast_offer(state, group_id);
    hello_peer(state, group_id, member_id_str, true);
}

/// Member removed, record half (before key rotation):
/// DAG ban (or vote-ban where the genesis policy requires
/// a vote), returning the post-removal binding the rotated
/// epoch key derives under. Re-adding unbans + re-invites.
pub(crate) fn record_member_removed(
    state: &AppState,
    group_id: Uuid,
    member_id_str: &str,
) -> Option<EpochKeyBinding> {
    ensure(state, group_id, true);
    let peer = state.session.canonical_identity(member_id_str);
    let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = guard.get_mut(&group_id.to_string())
        && !entry.node.dag.is_empty()
    {
        let vote = entry.node.dag.state().permissions.ban
            == aether_messaging::conversation_dag::BanPolicy::AdminVote;
        let event = if vote {
            DagEvent::VoteBan { peer }
        } else {
            DagEvent::Ban { peer }
        };
        append_event(state, group_id, entry, event);
        persist(state, group_id, entry);
    }
    drop(guard);
    epoch_key_binding(state, group_id)
}

/// Member removed, announce half (after rotation +
/// distribution to the remaining members).
pub(crate) fn announce_member_removed(state: &AppState, group_id: Uuid) {
    broadcast_offer(state, group_id);
}

/// We left the group: DAG leave commit, then offer broadcast.
pub(crate) fn on_left_group(state: &AppState, group_id: Uuid) {
    ensure(state, group_id, false);
    {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&group_id.to_string())
            && !entry.node.dag.is_empty()
        {
            append_event(state, group_id, entry, DagEvent::Leave);
            persist(state, group_id, entry);
        }
    }
    broadcast_offer(state, group_id);
}

/// Group key received (join / rotation): clone-on-join heads
/// exchange with the sender. An empty local DAG clones the
/// whole history page by page from this member.
pub(crate) fn on_group_key_received(state: &AppState, group_id: Uuid, sender: &str) {
    hello_peer(state, group_id, sender, false);
}

/// Peer session established: heads exchange for every shared
/// group (partition heal on reconnect).
pub(crate) fn on_peer_connected(state: &AppState, peer_id: &str) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    let canonical = state.session.canonical_identity(peer_id);
    for conversation in conversations {
        if conversation.kind == "direct" {
            continue;
        }
        if conversation
            .members
            .iter()
            .any(|m| m == peer_id || m == &canonical)
            && let Ok(group_id) = conversation.id.parse::<Uuid>()
        {
            hello_peer(state, group_id, peer_id, false);
        }
    }
}

/// slice3 completion: DAG event for a message body — inline
/// up to the commit cap, hash reference above it, `None` only
/// past the referenced-body cap (or empty). Large bodies are
/// no longer skipped: history anchors exactly what was sent.
fn event_for_body(text: &str, reply_to: Option<String>) -> Option<DagEvent> {
    if text.is_empty() || text.len() as u64 > MAX_REFERENCED_BODY_BYTES {
        return None;
    }
    if text.len() > MAX_BODY_BYTES {
        Some(DagEvent::MessageRef {
            body_ref: body_ref_for(text),
            reply_to,
        })
    } else {
        Some(DagEvent::Message {
            body: text.to_string(),
            reply_to,
        })
    }
}

/// Dual-write a group send: append the DAG message commit
/// (joining first when invited) and return its id to embed in
/// the live frame. `None` = DAG not bootstrapped/cloned yet or
/// body past the referenced-body cap; the live send proceeds
/// regardless (live path authoritative for delivery).
pub(crate) fn dual_write_send(
    state: &AppState,
    group_id: Uuid,
    message_id: Uuid,
    text: &str,
    reply_to_message: Option<&str>,
) -> Option<String> {
    if text.len() as u64 > MAX_REFERENCED_BODY_BYTES {
        warn!("dag dual-write skipped for {group_id}: body over referenced-body cap");
        return None;
    }
    ensure(state, group_id, true);
    let me = my_author_id(state);
    let commit_id = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get_mut(&group_id.to_string())?;
        if entry.node.dag.is_empty() {
            return None; // genesis not cloned yet
        }
        match entry.node.dag.state().role(&me) {
            Some(DagRole::Invited) => {
                append_event(state, group_id, entry, DagEvent::Join)?;
            }
            Some(role) if role.can_post() => {}
            _ => return None,
        }
        let reply_to = reply_to_message
            .and_then(|msg| entry.msg_map.get(msg).cloned())
            .filter(|anchor| entry.node.dag.contains(anchor));
        let id = append_event(state, group_id, entry, event_for_body(text, reply_to)?)?;
        entry.msg_map.insert(message_id.to_string(), id.clone());
        if entry.msg_map.len() > 2_048 {
            entry.msg_map.clear();
            entry.msg_map.insert(message_id.to_string(), id.clone());
            // slice3 completion: mappings were evicted, so
            // reconcile can no longer tell live rows from
            // missed ones — record that durably and stop
            // materialising (duplicates) for this group.
            // Tombstone/edit/verify on still-mapped rows and
            // all sync continue.
            let _ = state
                .store
                .put_app_state(&format!("dag-msg-map-evicted:{group_id}"), &true);
        }
        persist(state, group_id, entry);
        save_msg_map(state, group_id, entry);
        id
    };
    broadcast_offer(state, group_id);
    Some(commit_id)
}

/// Dual-write receive side: record the message->commit mapping
/// and fetch the commit (plus anything else we lack) from the
/// sender when we do not hold it yet. We never sign for others.
pub(crate) fn dual_write_receive(
    state: &AppState,
    group_id: Uuid,
    sender: &str,
    message_id: &str,
    dag_commit_id: Option<&str>,
) {
    ensure(state, group_id, false);
    // slice3 completion: if reconcile materialised this
    // message under its commit id (sync beat the live frame),
    // remove that row now — the live handler is about to store
    // the same message under its live id, and two rows for one
    // message must never survive.
    if let Some(commit_id) = dag_commit_id
        && commit_id != message_id
        && let Ok(Some(materialised)) = state.store.get_message(commit_id)
        && materialised.conversation_id == group_id.to_string()
    {
        let _ = state.store.delete_message(commit_id);
    }
    let mut need_sync = false;
    {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&group_id.to_string()) {
            if let Some(commit_id) = dag_commit_id {
                entry
                    .msg_map
                    .insert(message_id.to_string(), commit_id.to_string());
                save_msg_map(state, group_id, entry);
                need_sync = !entry.node.dag.contains(commit_id);
            } else {
                need_sync = entry.node.dag.is_empty();
            }
        }
    }
    if need_sync {
        hello_peer(state, group_id, sender, true);
    }
}

/// slice3: DAG commit id mapped from a live message id.
pub(crate) fn commit_id_for_message(
    state: &AppState,
    group_id: Uuid,
    message_id: &str,
) -> Option<String> {
    ensure(state, group_id, false);
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get(&group_id.to_string())
        .and_then(|entry| entry.msg_map.get(message_id).cloned())
}

/// slice3 completion: one DAG-authoritative history action.
#[derive(Debug, PartialEq)]
enum ReconcileAction {
    /// Projected message missing live: store it under its
    /// commit id (a later live copy replaces that row, see
    /// `dual_write_receive`).
    Materialise {
        commit_id: String,
        author: String,
        body: String,
        reply_to: Option<String>,
        wall_millis: u64,
    },
    /// DAG edit applies to the mapped live row.
    UpdateBody { message_id: String, body: String },
    /// DAG tombstone removes the live/materialised row.
    Delete { message_id: String },
    /// Live large body must match its signed hash reference.
    VerifyRef {
        message_id: String,
        body_ref: BodyRef,
    },
}

/// slice3 completion: pure reconcile plan. `live` resolves a
/// stored row by id. Safety rules (see module docs): no
/// materialising hash-referenced bodies, own messages, or
/// anything under a disappearing timer; tombstones/edits only
/// touch rows in this conversation.
fn plan_reconcile(
    dag_state: &DagState,
    msg_map: &HashMap<String, String>,
    live: &dyn Fn(&str) -> Option<MessageRecord>,
    me: &str,
    group_id: &str,
    no_materialise: bool,
) -> Vec<ReconcileAction> {
    let reverse: HashMap<&str, &str> = msg_map
        .iter()
        .map(|(msg, commit)| (commit.as_str(), msg.as_str()))
        .collect();
    let mut actions = Vec::new();
    for commit_id in &dag_state.message_order {
        let Some(message) = dag_state.messages.get(commit_id) else {
            continue;
        };
        let existing = reverse
            .get(commit_id.as_str())
            .and_then(|msg_id| live(msg_id))
            .or_else(|| live(commit_id))
            .filter(|row| row.conversation_id == group_id);
        if message.deleted {
            if let Some(row) = existing {
                actions.push(ReconcileAction::Delete {
                    message_id: row.id.clone(),
                });
            }
            continue;
        }
        if message.author == me {
            continue; // own live row is authoritative
        }
        match existing {
            Some(row) => {
                if let Some(body_ref) = &message.body_ref {
                    actions.push(ReconcileAction::VerifyRef {
                        message_id: row.id.clone(),
                        body_ref: body_ref.clone(),
                    });
                } else if message.edited && row.body != message.body {
                    actions.push(ReconcileAction::UpdateBody {
                        message_id: row.id.clone(),
                        body: message.body.clone(),
                    });
                }
            }
            None => {
                if message.body_ref.is_some() || no_materialise {
                    continue;
                }
                actions.push(ReconcileAction::Materialise {
                    commit_id: commit_id.clone(),
                    author: message.author.clone(),
                    body: message.body.clone(),
                    reply_to: message
                        .reply_to
                        .as_deref()
                        .and_then(|anchor| reverse.get(anchor).map(|id| (*id).to_string())),
                    wall_millis: message.wall_millis,
                });
            }
        }
    }
    actions
}

/// slice3 completion: apply the reconcile plan against the
/// store. Returns actions applied. No unread bump, no
/// notification — cloned/caught-up history is not new mail.
fn reconcile_history(state: &AppState, group_id: Uuid) -> usize {
    let (dag_state, msg_map) = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&group_id.to_string()) {
            Some(entry) if !entry.node.dag.is_empty() => {
                (entry.node.dag.state(), entry.msg_map.clone())
            }
            _ => return 0,
        }
    };
    let timer_set = aether_messaging::disappearing::timer_for(&state.store, &group_id.to_string())
        .ok()
        .flatten()
        .is_some();
    let map_evicted = state
        .store
        .get_app_state::<bool>(&format!("dag-msg-map-evicted:{group_id}"))
        .ok()
        .flatten()
        .unwrap_or(false);
    let live = |id: &str| state.store.get_message(id).ok().flatten();
    let actions = plan_reconcile(
        &dag_state,
        &msg_map,
        &live,
        &my_author_id(state),
        &group_id.to_string(),
        timer_set || map_evicted,
    );
    let mut applied = 0;
    for action in actions {
        match action {
            ReconcileAction::Materialise {
                commit_id,
                author,
                body,
                reply_to,
                wall_millis,
            } => {
                let row = MessageRecord {
                    id: commit_id,
                    conversation_id: group_id.to_string(),
                    sender_id: author,
                    kind: "text".to_string(),
                    body,
                    reply_to,
                    media_id: None,
                    sent_millis: wall_millis,
                    status: "delivered".to_string(),
                    edited_millis: None,
                    forwarded_from: None,
                    expires_at_millis: None,
                };
                if state.store.put_message(&row).is_ok() {
                    applied += 1;
                }
            }
            ReconcileAction::UpdateBody { message_id, body } => {
                if let Ok(Some(mut row)) = state.store.get_message(&message_id) {
                    row.body = body;
                    row.edited_millis = Some(now_millis());
                    if state.store.put_message(&row).is_ok() {
                        applied += 1;
                    }
                }
            }
            ReconcileAction::Delete { message_id } => {
                if state.store.delete_message(&message_id).is_ok() {
                    applied += 1;
                }
            }
            ReconcileAction::VerifyRef {
                message_id,
                body_ref,
            } => {
                if let Ok(Some(row)) = state.store.get_message(&message_id)
                    && !verify_body_ref(&row.body, &body_ref)
                {
                    // Live copy does not match the signed
                    // reference: never overwrite it from the
                    // DAG (we do not hold the true body), but
                    // say so loudly — it was altered in flight
                    // or mapped to the wrong message.
                    warn!(
                        "dag large-body verification failed for {message_id} in {group_id}: live body does not match signed hash reference"
                    );
                }
            }
        }
    }
    if applied > 0 {
        info!("dag reconcile {group_id}: {applied} history actions applied");
    }
    applied
}

/// Cast a ban/unban vote (vote-policy conversations; also
/// usable elsewhere). Returns whether the vote commit landed.
pub(crate) fn cast_vote(state: &AppState, group_id: Uuid, peer: &str, unban: bool) -> bool {
    ensure(state, group_id, true);
    let peer = state.session.canonical_identity(peer);
    let landed = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(&group_id.to_string()) {
            Some(entry) if !entry.node.dag.is_empty() => {
                let event = if unban {
                    DagEvent::VoteUnban { peer }
                } else {
                    DagEvent::VoteBan { peer }
                };
                let ok = append_event(state, group_id, entry, event).is_some();
                if ok {
                    persist(state, group_id, entry);
                }
                ok
            }
            _ => false,
        }
    };
    if landed {
        broadcast_offer(state, group_id);
    }
    landed
}

/// Handle an incoming sealed DAG sync frame. Returns true when
/// consumed (recognised kind), whatever the inner outcome.
pub(crate) fn handle_sync_frame(state: &AppState, peer: &iroh::EndpointId, payload: &[u8]) -> bool {
    let Ok(outer) = serde_json::from_slice::<DagSyncOuter>(payload) else {
        return false;
    };
    if outer.kind != DAG_SYNC_KIND {
        return false;
    }
    let Ok(ciphertext) = hex_decode(&outer.ciphertext_hex) else {
        return true;
    };
    let Ok((group_id, plaintext)) = state
        .session
        .decrypt_group_message_any(outer.epoch, &ciphertext)
    else {
        warn!("dag sync frame failed to decrypt (no key / wrong epoch)");
        return true;
    };
    let Ok(inner) = serde_json::from_slice::<DagSyncInner>(&plaintext) else {
        return true;
    };
    if inner.sender != peer.to_string() {
        warn!("dag sync sealed sender does not match its peer");
        return true;
    }
    if !peer_is_group_member(state, group_id, &inner.sender) {
        warn!("dag sync frame from non-member {} dropped", inner.sender);
        return true;
    }
    ensure(state, group_id, false);
    let actions = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get_mut(&group_id.to_string()) {
            Some(entry) => {
                entry
                    .node
                    .maintainer
                    .learn(member_id(&inner.sender), false, now_millis());
                entry
                    .node
                    .maintainer
                    .mark_connected(member_id(&inner.sender), now_millis());
                entry.node.handle(
                    member_id(&inner.sender),
                    inner.frame,
                    now_millis(),
                    &resolver(state, group_id),
                )
            }
            None => Vec::new(),
        }
    };
    execute_actions(state, group_id, actions);
    true
}

/// Node-tick swarm maintenance for every known group:
/// maintainer dial/drop/notify, wake closest-2, lease issue +
/// renewal, FIND refresh, checkpoint/prune, persistence.
/// Throttled internally; safe to call every tick.
pub(crate) fn tick(state: &AppState) {
    let now = now_millis();
    {
        let mut last = last_tick().lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(*last) < TICK_EVERY_MILLIS {
            return;
        }
        *last = now;
    }
    // Hydrate groups with persisted DAGs not yet in registry.
    if let Ok(metas) = state.store.list_dag_metas() {
        for meta in metas {
            if let Ok(group_id) = meta.app_conversation_id.parse::<Uuid>() {
                ensure(state, group_id, false);
            }
        }
    }
    let group_ids: Vec<Uuid> = {
        let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .keys()
            .filter_map(|k| k.parse::<Uuid>().ok())
            .collect()
    };
    for group_id in group_ids {
        // Learn roster members into the maintainer.
        let members = state.session.group_members(group_id).unwrap_or_default();
        let (actions, need_lease, checkpoint_due) = {
            let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.get_mut(&group_id.to_string()) else {
                continue;
            };
            for member in &members {
                if member != &state.local_peer_id {
                    entry.node.maintainer.learn(member_id(member), false, now);
                }
            }
            let pending = entry.node.clone_total.is_some();
            let actions = entry.node.maintain(now, pending);
            let need_lease = !entry.lease_issued && !entry.node.maintainer.connected().is_empty();
            let me = my_author_id(state);
            let checkpoint_due = entry.node.dag.len() > CHECKPOINT_AT_COMMITS
                && entry
                    .node
                    .dag
                    .state()
                    .role(&me)
                    .is_some_and(DagRole::is_admin_like);
            (actions, need_lease, checkpoint_due)
        };
        execute_actions(state, group_id, actions);
        // slice3 completion: execute any append_local actions
        // a caller path did not cover with broadcast_offer.
        drain_pending(state, group_id, false);
        if need_lease {
            renew_lease(state, group_id);
        }
        if checkpoint_due {
            checkpoint_and_prune(state, group_id);
        }
    }
}

fn checkpoint_and_prune(state: &AppState, group_id: Uuid) {
    let Some(sign) = sign_closure(state) else {
        return;
    };
    let dropped = {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.get_mut(&group_id.to_string()) else {
            return;
        };
        let checkpoint = entry.node.dag.make_checkpoint(
            my_author_id(state),
            state.local_peer_id.clone(),
            now_millis(),
            &sign,
        );
        match entry
            .node
            .append_local(checkpoint, &resolver(state, group_id))
        {
            Ok(actions) => entry.pending_actions.extend(actions),
            Err(_) => return,
        }
        let dropped = entry.node.dag.prune();
        for id in &dropped {
            entry.persisted.remove(id);
        }
        persist(state, group_id, entry);
        dropped
    };
    if let Some(conv) = state
        .store
        .get_dag_meta(&group_id.to_string())
        .ok()
        .flatten()
        .map(|meta| meta.dag_conversation_id)
    {
        for id in &dropped {
            let _ = state.store.delete_dag_commit(&conv, id);
        }
    }
    info!(
        "dag checkpoint+prune {group_id}: dropped {} commits",
        dropped.len()
    );
    broadcast_offer(state, group_id);
}

/// slice3 completion: vote progress for the status row — the
/// target closest to threshold, with a `×N` suffix when
/// several targets have open votes (was: whichever target
/// sorted first, silently hiding the rest). Language-neutral
/// numerals, EN/BN labels stay in strings.slint.
fn vote_progress(
    votes: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    threshold: usize,
) -> String {
    let Some(best) = votes.values().map(std::collections::BTreeSet::len).max() else {
        return String::new();
    };
    if votes.len() > 1 {
        format!("{best}/{threshold} \u{d7}{}", votes.len())
    } else {
        format!("{best}/{threshold}")
    }
}

/// slice3: fill the Slint DAG status row (mode badge,
/// sync/clone progress, invited/banned/left, vote progress,
/// fork banner). Labels are `S.dag-*` in strings.slint
/// (EN/BN); Rust supplies only codes and counts.
pub(crate) fn apply_status(app: &crate::AppWindow, state: &AppState, group_id: Uuid) {
    ensure(state, group_id, false);
    let guard = registry().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = guard.get(&group_id.to_string()) else {
        drop(guard);
        clear_status(app);
        return;
    };
    app.set_dag_visible(true);
    if entry.node.dag.is_empty() {
        // slice3 completion: report real clone progress while
        // empty (was hardcoded 0/0, so cloning a history from
        // scratch read as "Syncing · History 0").
        let (held, total) = entry.node.sync_progress();
        app.set_dag_mode_code("syncing".into());
        app.set_dag_held(i32::try_from(held).unwrap_or(i32::MAX));
        app.set_dag_clone_total(total.map_or(0, |t| i32::try_from(t).unwrap_or(i32::MAX)));
        app.set_dag_invited(0);
        app.set_dag_banned(0);
        app.set_dag_left(0);
        app.set_dag_ban_vote_progress("".into());
        app.set_dag_unban_vote_progress("".into());
        app.set_dag_fork(false);
        return;
    }
    let dag_state = entry.node.dag.state();
    app.set_dag_mode_code(dag_state.mode.as_str().into());
    let (held, total) = entry.node.sync_progress();
    // slice3 completion: while cloning, held/total are true
    // commit progress; once caught up, held is the full
    // history count including checkpoint-covered ancestry, so
    // pruning never shrinks the displayed history.
    let cloning = total.is_some_and(|total| total > held);
    let display_held = if cloning {
        held
    } else {
        entry.node.dag.history_count()
    };
    app.set_dag_held(i32::try_from(display_held).unwrap_or(i32::MAX));
    app.set_dag_clone_total(if cloning {
        total.map_or(0, |total| i32::try_from(total).unwrap_or(i32::MAX))
    } else {
        0
    });
    let count = |role: DagRole| {
        i32::try_from(dag_state.roles.values().filter(|r| **r == role).count()).unwrap_or(i32::MAX)
    };
    app.set_dag_invited(count(DagRole::Invited));
    app.set_dag_banned(count(DagRole::Banned));
    app.set_dag_left(count(DagRole::Left));
    let threshold = dag_state.vote_threshold();
    let progress = |votes: &std::collections::BTreeMap<
        String,
        std::collections::BTreeSet<String>,
    >| { vote_progress(votes, threshold) };
    app.set_dag_ban_vote_progress(progress(&dag_state.ban_votes).into());
    app.set_dag_unban_vote_progress(progress(&dag_state.unban_votes).into());
    app.set_dag_fork(entry.node.dag.heads().len() > 1);
}

/// slice3: hide the DAG status row (direct/saved/no chat).
pub(crate) fn clear_status(app: &crate::AppWindow) {
    app.set_dag_visible(false);
    app.set_dag_mode_code("".into());
    app.set_dag_held(0);
    app.set_dag_clone_total(0);
    app.set_dag_invited(0);
    app.set_dag_banned(0);
    app.set_dag_left(0);
    app.set_dag_ban_vote_progress("".into());
    app.set_dag_unban_vote_progress("".into());
    app.set_dag_fork(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_id_hex_and_fallback_stable() {
        let hex_id = "ab".repeat(32);
        assert_eq!(member_id(&hex_id), [0xab; 32]);
        assert_eq!(member_id("alice"), member_id("alice"));
        assert_ne!(member_id("alice"), member_id("bob"));
    }

    #[test]
    fn sync_frame_kind_recognised() {
        let outer = DagSyncOuter {
            kind: DAG_SYNC_KIND.to_string(),
            epoch: 3,
            ciphertext_hex: "00".into(),
        };
        let json = serde_json::to_vec(&outer).unwrap();
        let back: DagSyncOuter = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.kind, DAG_SYNC_KIND);
        // Inner frame round-trips through JSON (wire shape).
        let inner = DagSyncInner {
            sender: "peer".into(),
            frame: SwarmFrame::Request {
                heads: vec!["a".repeat(64)],
            },
        };
        let json = serde_json::to_vec(&inner).unwrap();
        let back: DagSyncInner = serde_json::from_slice(&json).unwrap();
        assert!(matches!(back.frame, SwarmFrame::Request { .. }));
    }

    #[test]
    fn large_body_commits_by_hash_reference_not_skipped() {
        let small = event_for_body("hi", None).unwrap();
        assert!(matches!(small, DagEvent::Message { .. }));
        let large_body = "y".repeat(MAX_BODY_BYTES + 5);
        match event_for_body(&large_body, None).unwrap() {
            DagEvent::MessageRef { body_ref, .. } => {
                assert!(verify_body_ref(&large_body, &body_ref));
            }
            other => panic!("expected MessageRef, got {other:?}"),
        }
        assert!(event_for_body("", None).is_none());
    }

    #[test]
    fn gossip_member_resolves_by_hex_endpoint() {
        let me = "aa".repeat(32);
        let roster = vec!["bb".repeat(32)];
        assert_eq!(
            peer_id_for_member(member_id(&roster[0]), &roster, &me).as_deref(),
            Some(roster[0].as_str())
        );
        // Not in roster: hex endpoint form, still dialable.
        let stranger = "cc".repeat(32);
        assert_eq!(
            peer_id_for_member(member_id(&stranger), &roster, &me).as_deref(),
            Some(stranger.as_str())
        );
        assert_eq!(
            peer_id_for_member(member_id(&me), &roster, &me).as_deref(),
            Some(me.as_str())
        );
    }

    #[test]
    fn vote_progress_shows_closest_and_count() {
        let mut votes: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        assert_eq!(vote_progress(&votes, 2), "");
        votes.insert("alice".into(), ["o1".to_string()].into_iter().collect());
        assert_eq!(vote_progress(&votes, 2), "1/2");
        votes.insert(
            "bob".into(),
            ["o1".to_string(), "o2".to_string()].into_iter().collect(),
        );
        assert_eq!(vote_progress(&votes, 3), "2/3 \u{d7}2");
    }

    #[test]
    fn reconcile_plan_materialises_missed_and_applies_tombstone() {
        use aether_messaging::conversation_dag::ProjectedMessage;
        let group = "group-1";
        let mut dag_state = DagState::default();
        let msg = |author: &str, body: &str, deleted: bool| ProjectedMessage {
            author: author.into(),
            body: body.into(),
            deleted,
            wall_millis: 42,
            ..Default::default()
        };
        dag_state
            .messages
            .insert("c1".into(), msg("alice", "missed", false));
        dag_state
            .messages
            .insert("c2".into(), msg("alice", "", true));
        dag_state
            .messages
            .insert("c3".into(), msg("me", "own", false));
        let mut referenced = msg("alice", "", false);
        referenced.body_ref = Some(body_ref_for(&"z".repeat(MAX_BODY_BYTES + 1)));
        dag_state.messages.insert("c4".into(), referenced);
        dag_state.message_order = vec!["c1".into(), "c2".into(), "c3".into(), "c4".into()];
        let mut msg_map = HashMap::new();
        msg_map.insert("live-2".to_string(), "c2".to_string());
        let live = |id: &str| {
            (id == "live-2").then(|| MessageRecord {
                id: id.into(),
                conversation_id: group.into(),
                sender_id: "alice".into(),
                kind: "text".into(),
                body: "gone".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "delivered".into(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
        };
        let actions = plan_reconcile(&dag_state, &msg_map, &live, "me", group, false);
        assert_eq!(
            actions,
            vec![
                ReconcileAction::Materialise {
                    commit_id: "c1".into(),
                    author: "alice".into(),
                    body: "missed".into(),
                    reply_to: None,
                    wall_millis: 42,
                },
                ReconcileAction::Delete {
                    message_id: "live-2".into()
                },
            ],
            "own + hash-referenced messages are not materialised"
        );
        // Disappearing timer: nothing materialises.
        let actions = plan_reconcile(&dag_state, &msg_map, &live, "me", group, true);
        assert_eq!(actions.len(), 1);
        assert!(matches!(actions[0], ReconcileAction::Delete { .. }));
    }
}
