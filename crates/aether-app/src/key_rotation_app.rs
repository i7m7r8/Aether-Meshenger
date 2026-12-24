//! Signed key-rotation statement wiring (reinstall / new
//! phone). Core statement, request and replay book live in
//! `aether_messaging::key_rotation`; this module is the app
//! half:
//!
//! - **New device**: [`create_request_text`] makes the signed
//!   request to hand to the old device;
//!   [`import_own_statement`] stores the statement the old
//!   device signed back, after checking it names *this*
//!   endpoint and identity. The stored statement then rides
//!   the public-identity exchange frame, so contacts link
//!   this device to the old contact automatically.
//! - **Old device**: [`create_statement_text`] verifies a
//!   pasted request and signs the statement (monotonic
//!   sequence persisted in the encrypted store).
//! - **Contact**: [`apply_statement_text`] verifies a
//!   statement, anchors the old fingerprint to a contact this
//!   device already accepted (or blocked — the block carries
//!   over), refuses rollbacks/forks via the persisted
//!   [`KeyRotationBook`], and links the successor: display
//!   name / created time inherited, fingerprint pinned,
//!   public identity stored, contact book accepted, direct
//!   conversation ready. A changed fingerprint resets
//!   verified and raises the safety-change alert with
//!   signed-rotation wording; a same-identity endpoint move
//!   (backup restore) keeps verified and drops a system
//!   message instead. Group/channel seats naming the
//!   predecessor are rewritten to the successor (members,
//!   admins, owner, channel state) with one group-key
//!   rotation and redistribution; a blocked predecessor is
//!   stripped instead and the successor is never seated.
//!
//! A statement anchored to an old identity this device never
//! accepted links nothing: it is self-consistent, but anyone
//! can mint an old key and sign a successor for it, so the
//! anchor — the pinned fingerprint of an accepted contact —
//! is the whole trust decision.
//!
//! - **Group gossip**: whoever first holds a verified
//!   statement (old device issuing it, successor importing
//!   it, or any member applying it) gossips it — ratchet-
//!   sealed per recipient, never plaintext — to the fellow
//!   members of every group/channel it rewrites, so seats
//!   follow the successor even for members who never
//!   handshake with it directly. Each copy is also
//!   deposited on the recipient's public DHT mailbox
//!   (durable pending queue, keeper-seeded until ack or
//!   statement expiry), so a member offline now still
//!   receives it on their next online even if every live
//!   gossiper has gone offline. Receivers require local
//!   group relevance + sender membership, apply under the
//!   same anchor rule, and forward once (persisted dedupe
//!   book, hop bound); an unanchored copy still forwards
//!   once, because another member may anchor it.

use std::collections::BTreeSet;
use std::sync::Arc;

use aether_crypto::safety_number;
use aether_messaging::capabilities::CapabilityGate;
use aether_messaging::envelope::CustomFrame;
use aether_messaging::key_rotation::{
    DEFAULT_ROTATION_TTL_MILLIS, KEY_ROTATION_GOSSIP_KIND, KeyRotationBook, KeyRotationDecision,
    KeyRotationGossipBook, KeyRotationGossipFrame, KeyRotationRequest, KeyRotationStatement,
    MAX_ROTATION_GOSSIP_HOPS, VerifiedKeyRotation,
};
use aether_store::records::{ContactRecord, MessageRecord};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, NodeRequest, capabilities_app, channel_app, display_name_for,
    distribute_group_key_best_effort, distribute_group_key_to_own_devices, establish_peer_session,
    invite_text_for, is_blocked, is_bn, linked_devices_app, note_safety_number_change, now_millis,
    peer_is_accepted_contact, record_expected_fingerprint, safety_change_app, save_known_peers,
    save_peer_identities,
};

/// Encrypted `app_state` key: this device's own rotation
/// statement text, included in identity exchanges.
const APP_STATE_OWN_STATEMENT: &str = "own_key_rotation_statement";
/// Encrypted `app_state` key: receiver replay/fork book.
const APP_STATE_ROTATION_BOOK: &str = "key_rotation_book";
/// Encrypted `app_state` key: last sequence this device
/// issued as the old key.
const APP_STATE_ISSUED_SEQUENCE: &str = "key_rotation_issued_sequence";
/// Encrypted `app_state` key: gossip dedupe book.
const APP_STATE_GOSSIP_BOOK: &str = "key_rotation_gossip_book";

/// What linking a statement did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedRotation {
    /// Successor endpoint id now linked.
    pub new_peer_id: String,
    /// Predecessor endpoint id it was linked from.
    pub old_peer_id: String,
    /// Display name carried over.
    pub display_name: String,
    /// Direct conversation with the successor.
    pub conversation_id: Uuid,
    /// `true` when only the endpoint moved (same identity).
    pub same_identity: bool,
    /// `true` when this exact statement was already applied.
    pub already_applied: bool,
    /// Groups/channels whose membership was rewritten from
    /// the predecessor to the successor by this application
    /// (0 on an idempotent replay once rewritten).
    pub groups_rewritten: usize,
}

/// This device's stored rotation statement text, if the old
/// device signed one for us and it has not expired.
#[must_use]
pub fn own_statement_text(state: &AppState) -> Option<String> {
    let text = state
        .store
        .get_app_state::<String>(APP_STATE_OWN_STATEMENT)
        .ok()
        .flatten()?;
    // Never present an expired statement: contacts would
    // refuse it and the identity exchange would carry dead
    // weight. A statement that no longer verifies for this
    // endpoint/identity (identity regenerated since) is
    // likewise dropped from presentation.
    let verified = KeyRotationStatement::decode_text(&text)
        .and_then(|statement| statement.verify(now_millis()))
        .ok()?;
    if verified.new_endpoint_id != state.local_peer_id
        || verified.new_fingerprint != state.fingerprint
    {
        return None;
    }
    Some(text)
}

/// Refuse rotation steps when the node failed to bind and
/// the identity fingerprint is standing in for the endpoint
/// id: both are 64 hex chars, so a request/statement naming
/// the fingerprint would parse everywhere and be honoured
/// nowhere (transport peer ids never equal it).
fn ensure_real_endpoint(state: &AppState) -> anyhow::Result<()> {
    if state.local_peer_id == state.fingerprint {
        anyhow::bail!(
            "the P2P node is not bound, so this device has no real endpoint id yet; \
             restart the app online and try the rotation handover again"
        );
    }
    Ok(())
}

/// New-device step 1: signed request text to hand to the old
/// device.
///
/// # Errors
///
/// Returns an error when the local identity cannot be loaded
/// or the local endpoint id is not a real endpoint (node
/// failed to bind, so the fingerprint is standing in for it —
/// a request naming that could never be honoured).
pub fn create_request_text(state: &AppState) -> anyhow::Result<String> {
    ensure_real_endpoint(state)?;
    let identity = state.identity.identity()?;
    let request = KeyRotationRequest::create(&identity, &state.local_peer_id, now_millis())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    request.encode_text().map_err(|e| anyhow::anyhow!("{e}"))
}

/// Old-device step: verify a pasted request and sign the
/// statement text to hand back to the new device (or share
/// with contacts directly). The sequence is monotonic per
/// this identity and persisted before the statement leaves,
/// so two statements can never share a sequence from this
/// device.
///
/// # Errors
///
/// Returns an error for a malformed/expired request, a no-op
/// rotation, or a store failure.
pub fn create_statement_text(state: &AppState, request_text: &str) -> anyhow::Result<String> {
    ensure_real_endpoint(state)?;
    let request =
        KeyRotationRequest::decode_text(request_text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let identity = state.identity.identity()?;
    let previous = state
        .store
        .get_app_state::<u64>(APP_STATE_ISSUED_SEQUENCE)
        .ok()
        .flatten()
        .unwrap_or(0);
    let sequence = previous.saturating_add(1);
    let statement = KeyRotationStatement::issue(
        &identity,
        &state.local_peer_id,
        &request,
        sequence,
        now_millis(),
        DEFAULT_ROTATION_TTL_MILLIS,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    state
        .store
        .put_app_state(APP_STATE_ISSUED_SEQUENCE, &sequence)?;
    let text = statement
        .encode_text()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // The old device knows every group the predecessor sits
    // in: gossip the statement to those members now, so
    // they rewrite the seat even if they never handshake
    // with the successor directly.
    gossip_to_group_members(state, &text, Some(&request.new_endpoint_id), 0);
    Ok(text)
}

/// New-device step 2: store the statement the old device
/// signed for this device. It must name this endpoint and
/// this identity; anything else is refused, never stored.
///
/// # Errors
///
/// Returns an error for a malformed/expired statement, one
/// naming a different successor, or a store failure.
pub fn import_own_statement(state: &AppState, statement_text: &str) -> anyhow::Result<()> {
    ensure_real_endpoint(state)?;
    let statement =
        KeyRotationStatement::decode_text(statement_text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let verified = statement
        .verify(now_millis())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if verified.new_endpoint_id != state.local_peer_id
        || verified.new_fingerprint != state.fingerprint
    {
        anyhow::bail!(
            "this rotation statement names a different successor (endpoint {}, fingerprint {}); \
             it was not signed for this device",
            verified.new_endpoint_id,
            verified.new_fingerprint
        );
    }
    state
        .store
        .put_app_state(APP_STATE_OWN_STATEMENT, &statement_text.trim().to_string())?;
    info!(
        "own key-rotation statement stored (sequence {}, same_identity={})",
        verified.sequence, verified.same_identity
    );
    // Any group this device already holds naming the
    // predecessor (restored backup) hears about the move
    // from the successor itself.
    gossip_to_group_members(state, statement_text.trim(), None, 0);
    Ok(())
}

fn load_book(state: &AppState) -> KeyRotationBook {
    state
        .store
        .get_app_state::<KeyRotationBook>(APP_STATE_ROTATION_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Find the accepted (or blocked) contact a statement's old
/// identity anchors to. Only a pinned-fingerprint match
/// anchors: exact endpoint+fingerprint agreement wins; a
/// fingerprint match under a different endpoint (the contact
/// already moved once) also anchors. An endpoint match with
/// no pinned fingerprint anchors nothing by itself (endpoint
/// ids are public; anyone can mint an old key naming one),
/// and one whose pinned fingerprint disagrees is a conflict.
fn anchor_contact(state: &AppState, verified: &VerifiedKeyRotation) -> Option<ContactRecord> {
    let contacts = state.store.list_contacts().ok()?;
    let fingerprint_of = |peer_id: &str| {
        state
            .peer_public_identity(peer_id)
            .map(|identity| identity.fingerprint())
            .or_else(|| state.expected_fingerprint(peer_id))
    };
    let mut fingerprint_match = None;
    for contact in contacts {
        let known = fingerprint_of(&contact.peer_id);
        if contact.peer_id == verified.old_endpoint_id {
            match known.as_deref() {
                Some(fingerprint) if fingerprint == verified.old_fingerprint => {
                    return Some(contact);
                }
                Some(_) => return None,
                // No pin: endpoint alone never anchors. Keep
                // scanning — another row may pin this
                // fingerprint (contact already moved once).
                None => continue,
            }
        }
        if known.as_deref() == Some(verified.old_fingerprint.as_str()) {
            fingerprint_match = Some(contact);
        }
    }
    fingerprint_match
}

/// Rewrite one id list: predecessor becomes successor
/// (deduped, position kept), or is removed when `successor`
/// is `None` (blocked predecessor: the successor inherits
/// the block, never the seat). Returns whether it changed.
fn rewrite_id_list(list: &mut Vec<String>, old: &str, successor: Option<&str>) -> bool {
    if !list.iter().any(|id| id == old) {
        return false;
    }
    let successor_present = successor.is_some_and(|new| list.iter().any(|id| id == new));
    let mut replaced = false;
    let mut out = Vec::with_capacity(list.len());
    for id in std::mem::take(list) {
        if id == old {
            if let Some(new) = successor
                && !successor_present
                && !replaced
            {
                out.push(new.to_string());
                replaced = true;
            }
        } else if !out.contains(&id) {
            out.push(id);
        }
    }
    *list = out;
    true
}

fn rewrite_id_set(
    set: &mut std::collections::BTreeSet<String>,
    old: &str,
    successor: Option<&str>,
) -> bool {
    if !set.remove(old) {
        return false;
    }
    if let Some(new) = successor {
        set.insert(new.to_string());
    }
    true
}

/// Rewrite every group/channel membership naming the
/// predecessor endpoint to the successor: conversation and
/// group records (members, admins, owner), channel state
/// (admins, subscribers, pending, invited, banned, views,
/// owner) and the live group session, whose key rotates
/// once so the predecessor endpoint cannot read later
/// messages and the successor cannot read earlier ones.
/// The rotated key + rewritten roster metadata is then
/// redistributed to every member (best effort; members
/// without a live session get it on their next handshake,
/// and a non-admin rotation may be refused by peers until
/// an admin rotates or they apply the statement themselves).
///
/// A blocked predecessor is stripped instead: the successor
/// inherits the block, so it is never seated, never sent a
/// group key, and owner/admin roles are vacated, not
/// transferred.
///
/// Idempotent: a replay after the rewrite changes nothing,
/// so statements applied before this rewrite existed heal
/// on their next presentation. Returns how many
/// groups/channels changed.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn rewrite_group_memberships(
    state: &AppState,
    old_peer_id: &str,
    new_peer_id: &str,
    display_name: &str,
    blocked: bool,
) -> usize {
    let successor = if blocked { None } else { Some(new_peer_id) };
    let mut group_ids: Vec<String> = Vec::new();
    if let Ok(records) = state.store.list_group_records() {
        for record in records {
            if !group_ids.contains(&record.id) {
                group_ids.push(record.id);
            }
        }
    }
    if let Ok(conversations) = state.store.list_conversations() {
        for conversation in conversations {
            if (conversation.kind == "group" || conversation.kind == "channel")
                && !group_ids.contains(&conversation.id)
            {
                group_ids.push(conversation.id);
            }
        }
    }
    let mut channel_book = channel_app::load_book(&state.store);
    for channel_id in channel_book.keys() {
        if !group_ids.contains(channel_id) {
            group_ids.push(channel_id.clone());
        }
    }

    let mut rewritten = 0usize;
    let mut channel_book_changed = false;
    for group_id_text in group_ids {
        let mut conversation = state
            .store
            .get_conversation(&group_id_text)
            .ok()
            .flatten()
            .filter(|record| record.kind == "group" || record.kind == "channel");
        let mut group_record = state.store.get_group_record(&group_id_text).ok().flatten();
        let channel_state = channel_book.get(&group_id_text);
        let names_old = conversation
            .as_ref()
            .is_some_and(|record| record.members.iter().any(|id| id == old_peer_id))
            || group_record.as_ref().is_some_and(|record| {
                record.members.iter().any(|id| id == old_peer_id)
                    || record.admins.iter().any(|id| id == old_peer_id)
                    || record.owner_id.as_deref() == Some(old_peer_id)
            })
            || channel_state.is_some_and(|channel| {
                channel.admins.contains(old_peer_id)
                    || channel.subscribers.contains(old_peer_id)
                    || channel.pending_join.contains(old_peer_id)
                    || channel.invited.contains(old_peer_id)
                    || channel.banned.contains(old_peer_id)
                    || channel
                        .meta
                        .as_ref()
                        .is_some_and(|meta| meta.owner_id == old_peer_id)
            });
        if !names_old {
            continue;
        }

        if let Some(record) = &mut conversation
            && rewrite_id_list(&mut record.members, old_peer_id, successor)
            && let Err(e) = state.store.put_conversation(record)
        {
            warn!("could not rewrite group conversation {group_id_text}: {e}");
        }
        if let Some(record) = &mut group_record {
            rewrite_id_list(&mut record.members, old_peer_id, successor);
            rewrite_id_list(&mut record.admins, old_peer_id, successor);
            if record.owner_id.as_deref() == Some(old_peer_id) {
                record.owner_id = successor.map(str::to_string);
            }
            if let Err(e) = state.store.put_group_record(record) {
                warn!("could not rewrite group record {group_id_text}: {e}");
            }
        }
        if let Some(channel) = channel_book.get_mut(&group_id_text) {
            rewrite_id_set(&mut channel.admins, old_peer_id, successor);
            rewrite_id_set(&mut channel.subscribers, old_peer_id, successor);
            rewrite_id_set(&mut channel.pending_join, old_peer_id, successor);
            rewrite_id_set(&mut channel.invited, old_peer_id, successor);
            // A channel ban is continuity too: it follows the
            // identity to the successor either way.
            rewrite_id_set(&mut channel.banned, old_peer_id, Some(new_peer_id));
            for viewers in channel.views.values_mut() {
                rewrite_id_set(viewers, old_peer_id, Some(new_peer_id));
            }
            if let Some(meta) = &mut channel.meta
                && meta.owner_id == old_peer_id
            {
                // Empty owner = vacated (blocked successor
                // must not inherit the channel).
                meta.owner_id = successor.unwrap_or_default().to_string();
            }
            channel_book_changed = true;
        }

        // Live session: replace + one key rotation, then
        // redistribute key + rewritten roster to everyone.
        let mut rotated = false;
        if let Ok(group_id) = Uuid::parse_str(&group_id_text) {
            if blocked {
                if state
                    .session
                    .group_members(group_id)
                    .is_ok_and(|members| members.iter().any(|id| id == old_peer_id))
                {
                    rotated = state
                        .session
                        .remove_group_member(group_id, old_peer_id)
                        .is_ok();
                }
            } else {
                rotated = matches!(
                    state
                        .session
                        .replace_group_member(group_id, old_peer_id, new_peer_id),
                    Ok(Some(_))
                );
            }
            if rotated {
                let members_after = state.session.group_members(group_id).unwrap_or_default();
                if !blocked
                    && members_after.iter().any(|id| id == new_peer_id)
                    && !state.session.has_session(new_peer_id)
                {
                    let _ = establish_peer_session(state, new_peer_id);
                }
                for member in &members_after {
                    if member != &state.local_peer_id {
                        distribute_group_key_best_effort(state, group_id, member);
                    }
                }
                distribute_group_key_to_own_devices(state, group_id);
            }
        }

        if conversation.is_some() {
            let body = if blocked {
                if is_bn(state) {
                    format!(
                        "{display_name}-এর পুরনো endpoint সরানো হয়েছে; rotation successor \
                         blocked থাকায় group-এ যোগ হয়নি। Group key rotate হয়েছে।"
                    )
                } else {
                    format!(
                        "{display_name}'s old endpoint was removed; the rotation successor \
                         was not seated because the contact is blocked. The group key rotated."
                    )
                }
            } else if is_bn(state) {
                format!(
                    "{display_name} নতুন endpoint-এ সরে এসেছেন; signed rotation statement \
                     যাচাই করে group membership successor-এ rewrite হয়েছে। Group key \
                     rotate হয়েছে।"
                )
            } else {
                format!(
                    "{display_name} moved to a new endpoint; a signed rotation statement \
                     verified and group membership was rewritten to the successor. The \
                     group key rotated."
                )
            };
            let record = MessageRecord {
                id: Uuid::now_v7().to_string(),
                conversation_id: group_id_text.clone(),
                sender_id: state.local_peer_id.clone(),
                kind: "system".to_string(),
                body,
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            };
            if let Err(e) = state.store.put_message(&record) {
                warn!("could not store group rotation system message: {e}");
            }
        }
        rewritten += 1;
        info!(
            "key rotation rewrote group {group_id_text}: {old_peer_id} -> {} (blocked={blocked}, key_rotated={rotated})",
            successor.unwrap_or("<stripped>")
        );
    }
    if channel_book_changed {
        channel_app::save_book(&state.store, &channel_book);
    }
    rewritten
}

/// Verify and apply a rotation statement presented by (or
/// for) the successor. `transport_peer_id`, when given, is
/// the authenticated endpoint the statement arrived from and
/// must be the successor it names.
///
/// Returns `Ok(None)` when the statement is valid but its old
/// identity is not an accepted/blocked contact here — nothing
/// is linked and nothing is recorded, so the same statement
/// can still apply after that contact is accepted.
///
/// # Errors
///
/// Returns an error for a malformed/expired/badly signed
/// statement, a transport/successor mismatch, a rollback or
/// fork, or a store failure.
pub fn apply_statement_text(
    state: &AppState,
    statement_text: &str,
    transport_peer_id: Option<&str>,
) -> anyhow::Result<Option<LinkedRotation>> {
    apply_statement_text_inner(
        state,
        statement_text,
        transport_peer_id,
        transport_peer_id,
        0,
    )
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn apply_statement_text_inner(
    state: &AppState,
    statement_text: &str,
    transport_peer_id: Option<&str>,
    gossip_exclude: Option<&str>,
    gossip_hop: u32,
) -> anyhow::Result<Option<LinkedRotation>> {
    let statement =
        KeyRotationStatement::decode_text(statement_text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let verified = statement
        .verify(now_millis())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(transport) = transport_peer_id
        && transport != verified.new_endpoint_id
    {
        anyhow::bail!(
            "rotation statement arrived from {transport} but names successor {}",
            verified.new_endpoint_id
        );
    }
    if verified.new_endpoint_id == state.local_peer_id {
        anyhow::bail!("rotation statement names this device as the successor");
    }
    let Some(old_contact) = anchor_contact(state, &verified) else {
        warn!(
            "rotation statement for {} anchored to unknown old identity {}; not linked",
            verified.new_endpoint_id, verified.old_fingerprint
        );
        return Ok(None);
    };
    let old_peer_id = old_contact.peer_id.clone();
    let old_accepted = peer_is_accepted_contact(state, &old_peer_id);
    if !old_accepted && !old_contact.blocked {
        warn!(
            "rotation statement anchored to {old_peer_id}, which is not an accepted contact; not linked"
        );
        return Ok(None);
    }

    // Replay/fork book before any mutation: a refused
    // statement must leave contacts exactly as they were.
    let mut book = load_book(state);
    let decision = book.check_and_record(&verified, now_millis());
    match decision {
        KeyRotationDecision::RejectedRollback => {
            anyhow::bail!(
                "rotation statement sequence {} is a rollback for this contact; refused",
                verified.sequence
            );
        }
        KeyRotationDecision::RejectedFork => {
            anyhow::bail!(
                "rotation statement sequence {} names a different successor than one already \
                 applied for this contact; refused",
                verified.sequence
            );
        }
        KeyRotationDecision::Applied | KeyRotationDecision::AlreadyApplied => {}
    }
    let already_applied = decision == KeyRotationDecision::AlreadyApplied;
    // The book is persisted after the contact/conversation
    // mutation below, before the alert: a crash in between
    // replays the same statement idempotently instead of
    // recording an application that never linked anything.

    let new_peer_id = verified.new_endpoint_id.clone();
    let existing_new = state.store.get_contact(&new_peer_id).ok().flatten();
    let display_name = existing_new
        .as_ref()
        .map(|contact| contact.display_name.clone())
        .filter(|name| !name.is_empty() && !new_peer_id.starts_with(name.as_str()))
        .unwrap_or_else(|| old_contact.display_name.clone());
    let new_number = safety_number(&state.fingerprint, &verified.new_fingerprint);
    let blocked =
        old_contact.blocked || existing_new.as_ref().is_some_and(|contact| contact.blocked);
    // Verified carries only when the identity itself did not
    // change; a new fingerprint must be re-compared even
    // though the old key endorsed it.
    let verified_flag = if verified.same_identity {
        old_contact.verified
            || existing_new
                .as_ref()
                .is_some_and(|contact| contact.verified)
    } else {
        false
    };
    state.store.put_contact(&ContactRecord {
        peer_id: new_peer_id.clone(),
        display_name: display_name.clone(),
        safety_number: Some(new_number.clone()),
        verified: verified_flag,
        blocked,
        // The old device's push endpoint wakes the old
        // device, not the successor: never carry it over.
        push_endpoint: existing_new
            .as_ref()
            .and_then(|contact| contact.push_endpoint.clone()),
        created_millis: old_contact.created_millis,
    })?;
    record_expected_fingerprint(state, &new_peer_id, &verified.new_fingerprint);

    // Store the successor's public identity so the handshake
    // can start without waiting for a separate exchange.
    let snapshot = match state.peer_identities.lock() {
        Ok(mut guard) => {
            guard.insert(new_peer_id.clone(), verified.new_public_identity.clone());
            Some(guard.clone())
        }
        Err(_) => None,
    };
    if let Some(snapshot) = snapshot {
        save_peer_identities(&state.store, &state.data_dir, &snapshot);
    }

    // Dialable address: id-only until the successor is seen
    // (DHT/LAN lookup fills it in); never invent addresses.
    if let Ok(endpoint_id) = new_peer_id.parse::<iroh::EndpointId>()
        && let Ok(mut peers) = state.known_peers.lock()
        && !peers.contains_key(&new_peer_id)
    {
        peers.insert(new_peer_id.clone(), iroh::EndpointAddr::new(endpoint_id));
        let fingerprints = state
            .expected_fingerprints
            .lock()
            .map_or_default(|guard| guard.clone());
        let text: std::collections::HashMap<String, String> = peers
            .iter()
            .map(|(id, addr)| {
                (
                    id.clone(),
                    invite_text_for(addr, fingerprints.get(id).map(String::as_str)),
                )
            })
            .collect();
        if let Err(e) = save_known_peers(&state.store, &state.data_dir, &text) {
            warn!("could not persist known peers after rotation link: {e}");
        }
    }

    // Direct conversation with the successor (reuse an
    // existing one; history with the predecessor stays in its
    // own chat, linked by the system messages below).
    let conversation_id = match state.store.list_conversations().ok().and_then(|records| {
        records.into_iter().find(|record| {
            record.kind == "direct"
                && !record.is_saved_messages
                && record.members.iter().any(|member| member == &new_peer_id)
        })
    }) {
        Some(record) => record.id.parse::<Uuid>().unwrap_or_else(|_| Uuid::now_v7()),
        None => {
            state
                .session
                .create_direct_conversation(&new_peer_id, &display_name)?
                .id
        }
    };

    if !blocked
        && let Ok(mut book) = state.contact_book.lock()
        && book.mark_accepted_via_rotation(&new_peer_id, conversation_id, Some(&display_name))
    {
        drop(book);
        crate::contact_presence::save_contact_book(state);
    }
    // Group/channel seats follow the identity: rewrite
    // memberships, roles and channel state to the successor
    // (or strip a blocked predecessor) and rotate group
    // keys. Runs on replay too — idempotent, and it heals
    // statements applied before this rewrite existed.
    let groups_rewritten =
        rewrite_group_memberships(state, &old_peer_id, &new_peer_id, &display_name, blocked);
    if !already_applied {
        state.store.put_app_state(APP_STATE_ROTATION_BOOK, &book)?;
    }

    if !already_applied {
        if verified.same_identity {
            // Endpoint moved, number unchanged: no safety
            // alert, but history must say why a new endpoint
            // is suddenly the same verified contact.
            let body = if is_bn(state) {
                format!(
                    "{display_name} নতুন endpoint-এ সরে এসেছেন; একই identity key দিয়ে সই \
                     করা rotation statement যাচাই হয়েছে। সেফটি নম্বর অপরিবর্তিত।"
                )
            } else {
                format!(
                    "{display_name} moved to a new endpoint; a rotation statement signed \
                     by the same identity key verified. The safety number is unchanged."
                )
            };
            let record = MessageRecord {
                id: Uuid::now_v7().to_string(),
                conversation_id: conversation_id.to_string(),
                sender_id: state.local_peer_id.clone(),
                kind: "system".to_string(),
                body,
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            };
            if let Err(e) = state.store.put_message(&record) {
                warn!("could not store rotation system message: {e}");
            }
        } else {
            // Fingerprint changed: alert with signed-rotation
            // wording, verified already reset above. The old
            // number is the predecessor contact's, derived
            // from the anchored old fingerprint when the
            // legacy contact row never stored one.
            let old_number = old_contact
                .safety_number
                .clone()
                .unwrap_or_else(|| safety_number(&state.fingerprint, &verified.old_fingerprint));
            note_safety_number_change(
                state,
                &new_peer_id,
                Some(&old_number),
                &new_number,
                old_contact.verified,
                safety_change_app::SafetyChangeKind::Accepted,
                true,
            );
        }
    }
    info!(
        "key rotation linked {old_peer_id} -> {new_peer_id} ({}) same_identity={} already_applied={already_applied}",
        display_name_for(state, &new_peer_id),
        verified.same_identity
    );
    // Fellow group members may never handshake with the
    // successor: gossip the self-authenticating statement
    // to them (sealed per recipient) so their seats rewrite
    // too. Runs on replay as well — the dedupe book makes
    // it a no-op for members already queued, and retries
    // members who had no known address last time.
    gossip_to_group_members(state, statement_text.trim(), gossip_exclude, gossip_hop);
    Ok(Some(LinkedRotation {
        new_peer_id,
        old_peer_id,
        display_name,
        conversation_id,
        same_identity: verified.same_identity,
        already_applied,
        groups_rewritten,
    }))
}

fn load_gossip_book(state: &AppState) -> KeyRotationGossipBook {
    state
        .store
        .get_app_state::<KeyRotationGossipBook>(APP_STATE_GOSSIP_BOOK)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Groups/channels this device holds whose roster names
/// either endpoint of the rotation, with their member lists.
/// Relevance is proven locally before anything is sent: a
/// statement is only gossiped into groups it actually
/// rewrites, never broadcast to every contact.
fn relevant_groups(state: &AppState, verified: &VerifiedKeyRotation) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut consider =
        |id: String, members: Vec<String>, groups: &mut Vec<(String, Vec<String>)>| {
            if seen.insert(id.clone())
                && members.iter().any(|member| {
                    member == &verified.old_endpoint_id || member == &verified.new_endpoint_id
                })
            {
                groups.push((id, members));
            }
        };
    if let Ok(conversations) = state.store.list_conversations() {
        for conversation in conversations {
            if conversation.kind == "group" || conversation.kind == "channel" {
                consider(conversation.id, conversation.members, &mut groups);
            }
        }
    }
    if let Ok(records) = state.store.list_group_records() {
        for record in records {
            consider(record.id, record.members, &mut groups);
        }
    }
    groups
}

/// Queue one sealed gossip copy to a device; `true` only
/// when the node task accepted it (no known address or a
/// full queue is honestly not sent, and the dedupe book is
/// not marked, so a later round retries).
fn queue_gossip_copy(state: &AppState, group_id: &str, device: &str, custom: &CustomFrame) -> bool {
    let Some(addr) = state.peer_addr(device) else {
        return false;
    };
    let Ok(conversation_id) = Uuid::parse_str(group_id) else {
        return false;
    };
    state
        .node_tx
        .try_send(NodeRequest::SendCustom {
            addr,
            conversation_id,
            frame: custom.clone(),
        })
        .is_ok()
}

/// Members eligible for a gossip copy before blocked /
/// capability / linked-device expansion: everyone except
/// this device, both rotation endpoints and the peer the
/// statement arrived from. Pure, so it is unit-tested.
fn base_recipients(
    members: &[String],
    local_peer_id: &str,
    verified: &VerifiedKeyRotation,
    exclude: Option<&str>,
) -> BTreeSet<String> {
    members
        .iter()
        .filter(|member| {
            member.as_str() != local_peer_id
                && member.as_str() != verified.old_endpoint_id
                && member.as_str() != verified.new_endpoint_id
                && Some(member.as_str()) != exclude
        })
        .cloned()
        .collect()
}

/// Gossip a verified statement to every fellow member of
/// every group/channel it rewrites, sealed per recipient
/// over the ratchet custom-frame channel, and deposit
/// each copy on the recipient's public DHT mailbox so an
/// offline member receives it on their next online even
/// if this device goes offline first (keeper-seeded
/// until ack/statement expiry; see
/// `dht_mailbox_app::queue_key_rotation_deposit`).
/// Excludes this device, both rotation endpoints and
/// `exclude` (the peer it arrived from). Blocked
/// recipients are skipped, as are peers known to run a
/// build without gossip support (`Unknown` still gets a
/// copy — old builds ignore unknown custom kinds; a peer
/// known to lack the DHT-mailbox kind gets live only).
/// Linked devices of each member are included. Returns
/// how many copies were queued live or for deposit.
pub fn gossip_to_group_members(
    state: &AppState,
    statement_text: &str,
    exclude: Option<&str>,
    hop: u32,
) -> usize {
    if hop > MAX_ROTATION_GOSSIP_HOPS {
        return 0;
    }
    let Ok(verified) = KeyRotationStatement::decode_text(statement_text.trim())
        .and_then(|statement| statement.verify(now_millis()))
    else {
        return 0;
    };
    let groups = relevant_groups(state, &verified);
    if groups.is_empty() {
        return 0;
    }
    let mut book = load_gossip_book(state);
    let mut queued = 0usize;
    let mut book_changed = false;
    for (group_id, members) in groups {
        let frame = KeyRotationGossipFrame {
            conversation_id: group_id.clone(),
            statement_text: statement_text.trim().to_string(),
            hop,
        };
        let Ok(custom) = frame.to_custom_frame() else {
            continue;
        };
        let mut recipients: BTreeSet<String> = BTreeSet::new();
        for member in base_recipients(&members, &state.local_peer_id, &verified, exclude) {
            if is_blocked(state, &member)
                || capabilities_app::gate(state, &member, "key_rotation_gossip")
                    == CapabilityGate::Unsupported
            {
                continue;
            }
            recipients.extend(linked_devices_app::peer_device_ids(state, &member));
        }
        recipients.remove(&state.local_peer_id);
        if let Some(exclude) = exclude {
            recipients.remove(exclude);
        }
        for recipient in recipients {
            if is_blocked(state, &recipient) {
                continue;
            }
            // Peek without marking: only a copy that went
            // somewhere earns the dedupe entry — queued
            // live, or durably queued for DHT mailbox
            // deposit with DHT on and a session to seal it
            // under — so unreachable members are retried
            // next round instead of marked sent.
            let mut probe = book.clone();
            if !probe.mark_sent(
                &verified.statement_id,
                &group_id,
                &recipient,
                verified.expires_millis,
                now_millis(),
            ) {
                continue;
            }
            let live = queue_gossip_copy(state, &group_id, &recipient, &custom);
            let deposited =
                capabilities_app::gate(state, &recipient, "key_rotation_gossip_dht_mailbox")
                    != CapabilityGate::Unsupported
                    && crate::dht_mailbox_app::queue_key_rotation_deposit(
                        state,
                        &custom,
                        &recipient,
                        verified.expires_millis,
                    );
            if live || deposited {
                book = probe;
                book_changed = true;
                queued += 1;
            }
        }
    }
    if book_changed && let Err(e) = state.store.put_app_state(APP_STATE_GOSSIP_BOOK, &book) {
        warn!("could not persist key-rotation gossip book: {e}");
    }
    if queued > 0 {
        info!("key-rotation statement gossiped to {queued} group member device(s) (hop {hop})");
    }
    queued
}

/// What handling one gossip copy did, for DHT mailbox
/// ack honesty: only [`Self::Landed`] earns the tombstone
/// ack. A refused/unanchored deposit stays unacked and
/// retries on later polls until statement expiry — the
/// group may be joined, or the predecessor accepted, in
/// the meantime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GossipOutcome {
    /// Not a gossip frame.
    NotGossip,
    /// Statement applied (seat rewrite done).
    Landed,
    /// Gossip frame refused or unanchored here (forwarded
    /// once when relevant): no ack, retry until expiry.
    Refused,
}

/// Handle an incoming gossip copy; `true` when it was a
/// gossip frame (valid or not — it must not fall through).
pub fn handle_frame(state: &Arc<AppState>, peer: &str, custom: &CustomFrame) -> bool {
    handle_frame_outcome(state, peer, custom) != GossipOutcome::NotGossip
}

/// [`handle_frame`] with the outcome the DHT mailbox
/// ingest needs for ack honesty.
///
/// Trust rules, unchanged from direct presentation: the
/// statement verifies on its own signatures, the named
/// group must be one this device holds naming the old or
/// new endpoint, the sender must be a member of that group
/// (or one of the rotation endpoints), and linking still
/// anchors the old identity to an accepted/blocked contact
/// here. An unanchored statement links nothing locally but
/// is still forwarded once — another member may anchor it —
/// because local group relevance is already proven.
pub(crate) fn handle_frame_outcome(
    state: &Arc<AppState>,
    peer: &str,
    custom: &CustomFrame,
) -> GossipOutcome {
    if custom.kind != KEY_ROTATION_GOSSIP_KIND {
        return GossipOutcome::NotGossip;
    }
    let frame = match KeyRotationGossipFrame::from_custom_frame(custom) {
        Ok(Some(frame)) => frame,
        Ok(None) => return GossipOutcome::Refused,
        Err(e) => {
            warn!("bad key-rotation gossip frame from {peer}: {e}");
            return GossipOutcome::Refused;
        }
    };
    let verified = match KeyRotationStatement::decode_text(&frame.statement_text)
        .and_then(|statement| statement.verify(now_millis()))
    {
        Ok(verified) => verified,
        Err(e) => {
            warn!("key-rotation gossip from {peer} refused: {e}");
            return GossipOutcome::Refused;
        }
    };
    // Relevance + sender membership, from local records
    // only: a stranger cannot use gossip to make this
    // device link identities or relay statements for groups
    // it does not share.
    let groups = relevant_groups(state, &verified);
    let Some((_, members)) = groups
        .iter()
        .find(|(group_id, _)| group_id == &frame.conversation_id)
    else {
        warn!(
            "key-rotation gossip from {peer} for unknown/irrelevant group {}; dropped",
            frame.conversation_id
        );
        return GossipOutcome::Refused;
    };
    let sender_canonical = state.session.canonical_identity(peer);
    let sender_allowed = peer == verified.old_endpoint_id
        || peer == verified.new_endpoint_id
        || members
            .iter()
            .any(|member| member == peer || member == &sender_canonical);
    if !sender_allowed || is_blocked(state, peer) {
        warn!("key-rotation gossip from non-member {peer} dropped");
        return GossipOutcome::Refused;
    }
    match apply_statement_text_inner(
        state,
        &frame.statement_text,
        None,
        Some(peer),
        frame.hop.saturating_add(1),
    ) {
        Ok(Some(linked)) => {
            info!(
                "key-rotation gossip linked {} -> {} ({} group(s) rewritten, already_applied={})",
                linked.old_peer_id,
                linked.new_peer_id,
                linked.groups_rewritten,
                linked.already_applied
            );
            GossipOutcome::Landed
        }
        Ok(None) => {
            // Unanchored here: forward once so a member who
            // accepted the predecessor can still link. The
            // dedupe book bounds this to one forward round
            // per statement+group from this device. Not
            // Landed: a DHT deposit of this copy stays
            // unacked, so it can still land here if the
            // predecessor is accepted before expiry.
            let mut book = load_gossip_book(state);
            if book.mark_forwarded(
                &verified.statement_id,
                &frame.conversation_id,
                verified.expires_millis,
                now_millis(),
            ) {
                if let Err(e) = state.store.put_app_state(APP_STATE_GOSSIP_BOOK, &book) {
                    warn!("could not persist key-rotation gossip book: {e}");
                }
                gossip_to_group_members(
                    state,
                    &frame.statement_text,
                    Some(peer),
                    frame.hop.saturating_add(1),
                );
            }
            GossipOutcome::Refused
        }
        Err(e) => {
            warn!("key-rotation gossip from {peer} refused: {e}");
            GossipOutcome::Refused
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_crypto::Identity;
    use aether_messaging::key_rotation::DEFAULT_ROTATION_TTL_MILLIS;

    #[test]
    fn gossip_recipients_exclude_local_endpoints_and_sender() {
        let old = Identity::generate();
        let new = Identity::generate();
        let old_peer = "aa".repeat(32);
        let new_peer = "bb".repeat(32);
        let local = "cc".repeat(32);
        let request = KeyRotationRequest::create(&new, &new_peer, now_millis()).unwrap();
        let verified = KeyRotationStatement::issue(
            &old,
            &old_peer,
            &request,
            1,
            now_millis(),
            DEFAULT_ROTATION_TTL_MILLIS,
        )
        .unwrap()
        .verify(now_millis())
        .unwrap();
        let members = vec![
            local.clone(),
            old_peer,
            new_peer,
            "alice".to_string(),
            "bob".to_string(),
            "alice".to_string(),
        ];
        assert_eq!(
            base_recipients(&members, &local, &verified, Some("bob")),
            BTreeSet::from(["alice".to_string()])
        );
        assert_eq!(
            base_recipients(&members, &local, &verified, None),
            BTreeSet::from(["alice".to_string(), "bob".to_string()])
        );
    }
}
