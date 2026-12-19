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
//!   message instead.
//!
//! A statement anchored to an old identity this device never
//! accepted links nothing: it is self-consistent, but anyone
//! can mint an old key and sign a successor for it, so the
//! anchor — the pinned fingerprint of an accepted contact —
//! is the whole trust decision.

use aether_crypto::safety_number;
use aether_messaging::key_rotation::{
    DEFAULT_ROTATION_TTL_MILLIS, KeyRotationBook, KeyRotationDecision, KeyRotationRequest,
    KeyRotationStatement, VerifiedKeyRotation,
};
use aether_store::records::{ContactRecord, MessageRecord};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    AppState, display_name_for, invite_text_for, is_bn, note_safety_number_change, now_millis,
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
    statement.encode_text().map_err(|e| anyhow::anyhow!("{e}"))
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
/// identity anchors to. Exact endpoint+fingerprint agreement
/// wins; a fingerprint match under a different endpoint (the
/// contact already moved once) also anchors. An endpoint
/// match whose pinned fingerprint disagrees is a conflict
/// and anchors nothing.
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
            return match known {
                Some(fingerprint) if fingerprint != verified.old_fingerprint => None,
                _ => Some(contact),
            };
        }
        if known.as_deref() == Some(verified.old_fingerprint.as_str()) {
            fingerprint_match = Some(contact);
        }
    }
    fingerprint_match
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
    if !already_applied {
        state.store.put_app_state(APP_STATE_ROTATION_BOOK, &book)?;
    }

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
            .map(|guard| guard.clone())
            .unwrap_or_default();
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
            // number is the predecessor contact's.
            note_safety_number_change(
                state,
                &new_peer_id,
                old_contact.safety_number.as_deref(),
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
    Ok(Some(LinkedRotation {
        new_peer_id,
        old_peer_id,
        display_name,
        conversation_id,
        same_identity: verified.same_identity,
        already_applied,
    }))
}
