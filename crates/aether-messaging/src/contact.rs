//! Contact request -> accept flow.
//!
//! Rule (Imran, 2026-12-19): a request followed by the other
//! side's accept is enough. There is NO second verification step
//! from the requester and safety-number verification stays an
//! optional, separate flag: once accepted, both sides may message
//! immediately ([`ContactBook::can_message`]).
//!
//! Wire: [`ContactFrame`]s ride the existing ratchet-encrypted
//! [`CustomFrame`] passthrough with kinds `contact_request`,
//! `contact_accept`, `contact_decline` and `contact_block`
//! (send with `MessagingSession::send_custom_frame_via_node`).
//! The request proposes the 1:1 `conversation_id`; the accept
//! echoes it, so both devices unlock the *same* conversation.
//! Frames are only honoured when `frame.peer_id` equals the
//! authenticated envelope sender (checked in
//! [`ContactBook::apply_remote_frame`]).
//!
//! State is a serialisable [`ContactBook`] the app persists
//! (side table / JSON); this crate owns the transitions, not a
//! new store table.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result, now_millis};

/// `CustomFrame.kind` for a contact request.
pub const CONTACT_REQUEST_KIND: &str = "contact_request";
/// `CustomFrame.kind` for accepting a contact request.
pub const CONTACT_ACCEPT_KIND: &str = "contact_accept";
/// `CustomFrame.kind` for declining a contact request.
pub const CONTACT_DECLINE_KIND: &str = "contact_decline";
/// `CustomFrame.kind` for blocking (also sent on block-after-accept).
pub const CONTACT_BLOCK_KIND: &str = "contact_block";

/// Longest display name stored from a contact frame. The name
/// is peer-supplied and persisted in the book, so it is bounded
/// even though the transport frame that carried it may be far
/// larger.
pub const MAX_CONTACT_NAME_CHARS: usize = 256;
/// Longest greeting stored from a contact frame (see above).
pub const MAX_CONTACT_GREETING_CHARS: usize = 1_024;

/// What a [`ContactFrame`] does.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContactAction {
    /// "Please add me."
    Request,
    /// Accept is enough: messaging unlocks on both sides.
    Accept,
    /// Decline; the requester may ask again later.
    Decline,
    /// Block; further requests from this peer are dropped.
    Block,
}

impl ContactAction {
    /// The `CustomFrame.kind` string for this action.
    #[must_use]
    pub fn kind(self) -> &'static str {
        match self {
            Self::Request => CONTACT_REQUEST_KIND,
            Self::Accept => CONTACT_ACCEPT_KIND,
            Self::Decline => CONTACT_DECLINE_KIND,
            Self::Block => CONTACT_BLOCK_KIND,
        }
    }
}

/// One contact-flow wire frame (JSON payload of a [`CustomFrame`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactFrame {
    /// Request / accept / decline / block.
    pub action: ContactAction,
    /// Id of the request this frame belongs to. Accept/decline
    /// echo the request's id so stale replies are recognisable.
    pub request_id: Uuid,
    /// Sender peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Proposed (request) / agreed (accept) 1:1 conversation id.
    pub conversation_id: Uuid,
    /// Sender display name (request only, unverified).
    #[serde(default)]
    pub display_name: Option<String>,
    /// Optional greeting (request only).
    #[serde(default)]
    pub greeting: Option<String>,
    /// Unix millis when the frame was created.
    pub created_millis: u64,
    /// Crossed-request accept binding: the recipient's own
    /// request id this accept answers, when the agreed
    /// `request_id`/`conversation_id` pair is the *sender's*
    /// crossed request (convergence kept the smaller pair).
    /// Without it the recipient stale-ignored the accept
    /// forever whenever only one direction's request had
    /// arrived. Absent on every other frame; old peers
    /// ignore the unknown fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crossed_request_id: Option<Uuid>,
    /// Conversation id paired with `crossed_request_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crossed_conversation_id: Option<Uuid>,
}

impl ContactFrame {
    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: self.action.kind().to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for non-contact kinds
    /// (unknown kinds are ignored, never an error).
    ///
    /// # Errors
    ///
    /// Returns an error when a contact kind carries bad JSON or
    /// the payload action disagrees with the kind.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        let expected = match frame.kind.as_str() {
            CONTACT_REQUEST_KIND => ContactAction::Request,
            CONTACT_ACCEPT_KIND => ContactAction::Accept,
            CONTACT_DECLINE_KIND => ContactAction::Decline,
            CONTACT_BLOCK_KIND => ContactAction::Block,
            _ => return Ok(None),
        };
        if frame.payload_json.len() > 64 * 1024 {
            return Err(MessagingError::Invalid(
                "contact frame payload too large".into(),
            ));
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if parsed.action != expected {
            return Err(MessagingError::Invalid(
                "contact frame action does not match its kind".into(),
            ));
        }
        Ok(Some(parsed))
    }
}

/// Relationship state with one peer.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContactState {
    /// We asked; waiting for their accept/decline.
    PendingOutgoing,
    /// They asked; waiting for our accept/decline.
    PendingIncoming,
    /// Accepted. Messaging is unlocked; no further verify step.
    Accepted,
    /// Declined (either direction). A fresh request is allowed.
    Declined,
    /// Blocked by us. Their frames are dropped.
    Blocked,
}

/// Per-peer contact record held in a [`ContactBook`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactEntry {
    /// Peer id.
    pub peer_id: String,
    /// Current state.
    pub state: ContactState,
    /// Request id of the live/last request.
    pub request_id: Uuid,
    /// Agreed (or proposed) 1:1 conversation id.
    pub conversation_id: Uuid,
    /// Unverified display name from their request, if any.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Greeting from their request, if any.
    #[serde(default)]
    pub greeting: Option<String>,
    /// Unix millis of the last transition.
    pub updated_millis: u64,
    /// The peer's own crossed request id, when crossed
    /// convergence kept our pair as the agreed one. The
    /// accept we (re-)send binds to this pair via
    /// `ContactFrame::crossed_request_id`, including on
    /// retransmission after the first accept was lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_request_id: Option<Uuid>,
    /// Conversation id paired with `peer_request_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_conversation_id: Option<Uuid>,
    /// Crossed-request marker: while `PendingOutgoing`, the
    /// peer's own request has also arrived (`peer_request_id`
    /// / `peer_conversation_id` hold their pair) and is
    /// waiting for our explicit Accept/Decline. Crossed
    /// requests used to auto-accept silently — no
    /// `PendingIncoming`, no notification, no Accept button.
    /// The marker surfaces the request (pending list, chat
    /// Accept row, shade actions) without losing our
    /// outgoing pair; convergence on the smaller pair
    /// happens at the Accept tap, not on arrival. Cleared
    /// on accept/decline/block and on a fresh request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crossed_incoming: bool,
}

/// What applying a remote contact frame did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactOutcome {
    /// A new incoming request is pending our decision.
    RequestReceived {
        /// Requesting peer.
        peer_id: String,
    },
    /// Both sides are now accepted and may message.
    Accepted {
        /// Peer.
        peer_id: String,
        /// Agreed conversation id.
        conversation_id: Uuid,
    },
    /// The peer declined our request.
    Declined {
        /// Peer.
        peer_id: String,
    },
    /// The peer blocked us (or we recorded their block).
    Blocked {
        /// Peer.
        peer_id: String,
    },
    /// Duplicate / stale / blocked-peer frame: nothing changed.
    Ignored {
        /// Peer.
        peer_id: String,
        /// Why, for honest UI/log surfacing.
        reason: &'static str,
    },
}

/// All contact relationships, keyed by peer id. Serialisable so
/// the app can persist it as one JSON side record.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactBook {
    entries: BTreeMap<String, ContactEntry>,
}

fn clean(value: Option<&str>, max_chars: usize) -> Option<String> {
    let value = value?.trim();
    if value.is_empty() {
        return None;
    }
    Some(value.chars().take(max_chars).collect())
}

impl ContactBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Entry for a peer, if any.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<&ContactEntry> {
        self.entries.get(peer_id)
    }

    /// State for a peer, if any.
    #[must_use]
    pub fn state(&self, peer_id: &str) -> Option<ContactState> {
        self.entries.get(peer_id).map(|e| e.state)
    }

    /// Every (peer id, state) pair, sorted by peer id.
    /// Full-snapshot readers (trust derivation for a whole
    /// list) take the states in one pass under one lock
    /// instead of re-locking the book per row.
    pub fn states(&self) -> impl Iterator<Item = (&str, ContactState)> {
        self.entries
            .iter()
            .map(|(peer_id, entry)| (peer_id.as_str(), entry.state))
    }

    /// Every book key, sorted (the map is a `BTreeMap`).
    /// The app scans these for alias keys of one canonical
    /// identity when an entry was ingested under a device id
    /// before the alias was learned.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Peers waiting for our accept/decline, oldest first.
    #[must_use]
    pub fn pending_incoming(&self) -> Vec<&ContactEntry> {
        let mut pending: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.state == ContactState::PendingIncoming)
            .collect();
        pending.sort_by_key(|e| e.updated_millis);
        pending
    }

    /// Peers whose request we sent and still await accept for.
    /// The app retransmits these frames until accepted: the
    /// first send often races session establishment (no
    /// ratchet yet, frame dropped) or a dead address, and a
    /// single best-effort send meant the request never arrived
    /// and no notification ever showed on the other phone.
    #[must_use]
    pub fn pending_outgoing(&self) -> Vec<&ContactEntry> {
        let mut pending: Vec<_> = self
            .entries
            .values()
            .filter(|e| e.state == ContactState::PendingOutgoing)
            .collect();
        pending.sort_by_key(|e| e.updated_millis);
        pending
    }

    /// Rebuild the accept frame for an already-accepted peer,
    /// to re-send when their request arrives again (their copy
    /// of our accept was lost; without this they stay pending
    /// forever while we show accepted).
    #[must_use]
    pub fn accept_frame_for(&self, local_peer_id: &str, peer_id: &str) -> Option<ContactFrame> {
        let entry = self.entries.get(peer_id)?;
        (entry.state == ContactState::Accepted).then(|| ContactFrame {
            action: ContactAction::Accept,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: now_millis(),
            crossed_request_id: entry.peer_request_id,
            crossed_conversation_id: entry.peer_conversation_id,
        })
    }

    /// Whether messaging this peer is unlocked. Accept is
    /// enough: no safety-number verification is required here.
    #[must_use]
    pub fn can_message(&self, peer_id: &str) -> bool {
        self.state(peer_id) == Some(ContactState::Accepted)
    }

    /// Peer ids of every accepted contact (story audience,
    /// presence fan-out), sorted for stable ordering.
    #[must_use]
    pub fn accepted_peers(&self) -> Vec<String> {
        // Keyed by peer id: trust the map key, not the entry's
        // copy of it (a deserialised book could disagree).
        let mut peers: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| e.state == ContactState::Accepted)
            .map(|(peer_id, _)| peer_id.clone())
            .collect();
        peers.sort();
        peers
    }

    /// Start (or retry, after a decline) a request to `peer_id`.
    /// Returns the frame to send. Idempotent while already
    /// pending or accepted: returns the existing request frame.
    ///
    /// # Errors
    ///
    /// Returns an error when the peer is blocked by us.
    pub fn request(
        &mut self,
        local_peer_id: &str,
        peer_id: &str,
        display_name: Option<&str>,
        greeting: Option<&str>,
    ) -> Result<ContactFrame> {
        self.request_with_conversation(
            local_peer_id,
            peer_id,
            display_name,
            greeting,
            Uuid::now_v7(),
        )
    }

    /// Like [`Self::request`], seeding a fresh/declined
    /// entry with the caller's local conversation row id
    /// so the agreed id equals the local row by
    /// construction (no X/Y split). Existing pending or
    /// accepted entries keep their agreed id.
    ///
    /// # Errors
    ///
    /// Returns [`MessagingError::Invalid`] when
    /// `conversation_id` is nil, and the same errors as
    /// [`Self::request`] otherwise.
    pub fn request_with_conversation(
        &mut self,
        local_peer_id: &str,
        peer_id: &str,
        display_name: Option<&str>,
        greeting: Option<&str>,
        conversation_id: Uuid,
    ) -> Result<ContactFrame> {
        if conversation_id.is_nil() {
            return Err(MessagingError::Invalid(
                "conversation id must not be nil".into(),
            ));
        }
        if peer_id.is_empty() || peer_id == local_peer_id {
            return Err(MessagingError::Invalid(
                "cannot request contact with ourselves or an empty peer id".into(),
            ));
        }
        if let Some(entry) = self.entries.get(peer_id) {
            match entry.state {
                ContactState::Blocked => {
                    return Err(MessagingError::Invalid(format!(
                        "peer {peer_id} is blocked; unblock before requesting"
                    )));
                }
                ContactState::PendingOutgoing | ContactState::Accepted => {
                    return Ok(ContactFrame {
                        action: ContactAction::Request,
                        request_id: entry.request_id,
                        peer_id: local_peer_id.to_string(),
                        conversation_id: entry.conversation_id,
                        display_name: clean(display_name, MAX_CONTACT_NAME_CHARS),
                        greeting: clean(greeting, MAX_CONTACT_GREETING_CHARS),
                        created_millis: now_millis(),
                        crossed_request_id: None,
                        crossed_conversation_id: None,
                    });
                }
                // They already asked us: our "request" is an
                // accept (crossed requests need no extra step).
                ContactState::PendingIncoming => return self.accept(local_peer_id, peer_id),
                ContactState::Declined => {}
            }
        }
        let entry = ContactEntry {
            peer_id: peer_id.to_string(),
            state: ContactState::PendingOutgoing,
            request_id: Uuid::now_v7(),
            conversation_id,
            display_name: None,
            greeting: None,
            updated_millis: now_millis(),
            peer_request_id: None,
            peer_conversation_id: None,
            crossed_incoming: false,
        };
        let frame = ContactFrame {
            action: ContactAction::Request,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: clean(display_name, MAX_CONTACT_NAME_CHARS),
            greeting: clean(greeting, MAX_CONTACT_GREETING_CHARS),
            created_millis: entry.updated_millis,
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        self.entries.insert(peer_id.to_string(), entry);
        Ok(frame)
    }

    /// Converge a crossed entry on the smaller request pair
    /// at the explicit Accept tap: if the peer's pair sorts
    /// first it becomes the agreed pair and ours becomes the
    /// crossed binding the accept frame echoes, so the peer
    /// unlocks even if our own request never reached them.
    /// No-op unless the crossed marker is set with a peer
    /// pair recorded. Clears the marker either way.
    fn converge_crossed(entry: &mut ContactEntry) {
        if entry.crossed_incoming
            && let (Some(peer_request), Some(peer_conversation)) =
                (entry.peer_request_id, entry.peer_conversation_id)
            && peer_request < entry.request_id
        {
            entry.peer_request_id = Some(entry.request_id);
            entry.peer_conversation_id = Some(entry.conversation_id);
            entry.request_id = peer_request;
            entry.conversation_id = peer_conversation;
        }
        entry.crossed_incoming = false;
    }

    /// Accept a pending incoming request. This single accept
    /// unlocks messaging on both sides once the returned frame
    /// reaches the requester; locally it unlocks immediately.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no pending incoming
    /// request from this peer.
    pub fn accept(&mut self, local_peer_id: &str, peer_id: &str) -> Result<ContactFrame> {
        if peer_id.is_empty() || peer_id == local_peer_id {
            return Err(MessagingError::Invalid(
                "cannot accept a contact request from ourselves".into(),
            ));
        }
        let Some(entry) = self.entries.get_mut(peer_id) else {
            return Err(MessagingError::Invalid(format!(
                "no contact request from {peer_id} to accept"
            )));
        };
        if entry.state == ContactState::Accepted {
            // Idempotent re-accept (frame may have been lost).
        } else if entry.state != ContactState::PendingIncoming
            && !(entry.state == ContactState::PendingOutgoing && entry.crossed_incoming)
        {
            return Err(MessagingError::Invalid(format!(
                "no pending contact request from {peer_id} to accept"
            )));
        }
        // Crossed marker: explicit tap converges the pair.
        Self::converge_crossed(entry);
        entry.state = ContactState::Accepted;
        entry.updated_millis = now_millis();
        Ok(ContactFrame {
            action: ContactAction::Accept,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: entry.peer_request_id,
            crossed_conversation_id: entry.peer_conversation_id,
        })
    }

    /// Accept a crossed room redeem: we hold `PendingOutgoing`
    /// to the scanner and their redeem proved consent, but
    /// the issuer still taps Accept (no auto-accept). The
    /// frame echoes our pair; the scanner crossed-binds it
    /// to their real pair via their redeem-peer record.
    ///
    /// # Errors
    /// When there is no pending outgoing request to this peer.
    pub fn accept_redeemed_crossed(
        &mut self,
        local_peer_id: &str,
        peer_id: &str,
    ) -> Result<ContactFrame> {
        let Some(entry) = self.entries.get_mut(peer_id) else {
            return Err(MessagingError::Invalid(format!(
                "no crossed room redeem from {peer_id} to accept"
            )));
        };
        if entry.state != ContactState::PendingOutgoing {
            return Err(MessagingError::Invalid(format!(
                "no crossed room redeem from {peer_id} to accept"
            )));
        }
        Self::converge_crossed(entry);
        entry.state = ContactState::Accepted;
        entry.updated_millis = now_millis();
        Ok(ContactFrame {
            action: ContactAction::Accept,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: entry.peer_request_id,
            crossed_conversation_id: entry.peer_conversation_id,
        })
    }

    /// Decline a crossed room redeem (see
    /// [`Self::accept_redeemed_crossed`]).
    ///
    /// # Errors
    /// When there is no pending outgoing request to this peer.
    pub fn decline_redeemed_crossed(
        &mut self,
        local_peer_id: &str,
        peer_id: &str,
    ) -> Result<ContactFrame> {
        let Some(entry) = self.entries.get_mut(peer_id) else {
            return Err(MessagingError::Invalid(format!(
                "no crossed room redeem from {peer_id} to decline"
            )));
        };
        if entry.state != ContactState::PendingOutgoing {
            return Err(MessagingError::Invalid(format!(
                "no crossed room redeem from {peer_id} to decline"
            )));
        }
        entry.crossed_incoming = false;
        entry.state = ContactState::Declined;
        entry.updated_millis = now_millis();
        Ok(ContactFrame {
            action: ContactAction::Decline,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: entry.peer_request_id,
            crossed_conversation_id: entry.peer_conversation_id,
        })
    }

    /// Decline a pending incoming request.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no pending incoming
    /// request from this peer.
    pub fn decline(&mut self, local_peer_id: &str, peer_id: &str) -> Result<ContactFrame> {
        let Some(entry) = self.entries.get_mut(peer_id) else {
            return Err(MessagingError::Invalid(format!(
                "no contact request from {peer_id} to decline"
            )));
        };
        let crossed = entry.state == ContactState::PendingOutgoing && entry.crossed_incoming;
        if entry.state != ContactState::PendingIncoming && !crossed {
            return Err(MessagingError::Invalid(format!(
                "no pending contact request from {peer_id} to decline"
            )));
        }
        entry.crossed_incoming = false;
        entry.state = ContactState::Declined;
        entry.updated_millis = now_millis();
        if crossed
            && let (Some(peer_request), Some(peer_conversation)) =
                (entry.peer_request_id, entry.peer_conversation_id)
        {
            // The decline must echo the pair the peer is
            // waiting on or their book stale-ignores it.
            // Adopting their pair as the entry pair also
            // arms the declined-replay guard against a
            // re-delivery of that exact request; our pair
            // stays as the crossed binding.
            let our_request = entry.request_id;
            let our_conversation = entry.conversation_id;
            entry.request_id = peer_request;
            entry.conversation_id = peer_conversation;
            entry.peer_request_id = Some(our_request);
            entry.peer_conversation_id = Some(our_conversation);
            return Ok(ContactFrame {
                action: ContactAction::Decline,
                request_id: peer_request,
                peer_id: local_peer_id.to_string(),
                conversation_id: peer_conversation,
                display_name: None,
                greeting: None,
                created_millis: entry.updated_millis,
                crossed_request_id: Some(our_request),
                crossed_conversation_id: Some(our_conversation),
            });
        }
        Ok(ContactFrame {
            action: ContactAction::Decline,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: None,
            crossed_conversation_id: None,
        })
    }

    /// Block a peer from any state. Returns the frame to send
    /// (sending is optional; blocking works locally regardless).
    pub fn block(&mut self, local_peer_id: &str, peer_id: &str) -> ContactFrame {
        let entry = self
            .entries
            .entry(peer_id.to_string())
            .or_insert_with(|| ContactEntry {
                peer_id: peer_id.to_string(),
                state: ContactState::Blocked,
                request_id: Uuid::now_v7(),
                conversation_id: Uuid::now_v7(),
                display_name: None,
                greeting: None,
                updated_millis: now_millis(),
                peer_request_id: None,
                peer_conversation_id: None,
                crossed_incoming: false,
            });
        entry.state = ContactState::Blocked;
        entry.crossed_incoming = false;
        entry.updated_millis = now_millis();
        ContactFrame {
            action: ContactAction::Block,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: None,
            crossed_conversation_id: None,
        }
    }

    /// Mark a successor endpoint accepted because a signed
    /// key-rotation statement linked it to an already-accepted
    /// contact (see `key_rotation`). The caller must have
    /// verified the statement and anchored the old identity
    /// before calling this: it is the local half of that
    /// decision, not a wire frame. A peer blocked or declined
    /// in its own right is never resurrected by a rotation.
    /// Returns `true` when the entry is accepted afterwards.
    pub fn mark_accepted_via_rotation(
        &mut self,
        peer_id: &str,
        conversation_id: Uuid,
        display_name: Option<&str>,
    ) -> bool {
        if matches!(
            self.state(peer_id),
            Some(ContactState::Blocked | ContactState::Declined)
        ) {
            return false;
        }
        let entry = self
            .entries
            .entry(peer_id.to_string())
            .or_insert_with(|| ContactEntry {
                peer_id: peer_id.to_string(),
                state: ContactState::Accepted,
                request_id: Uuid::now_v7(),
                conversation_id,
                display_name: clean(display_name, MAX_CONTACT_NAME_CHARS),
                greeting: None,
                updated_millis: now_millis(),
                peer_request_id: None,
                peer_conversation_id: None,
                crossed_incoming: false,
            });
        entry.state = ContactState::Accepted;
        entry.crossed_incoming = false;
        entry.conversation_id = conversation_id;
        if entry.display_name.is_none() {
            entry.display_name = clean(display_name, MAX_CONTACT_NAME_CHARS);
        }
        entry.updated_millis = now_millis();
        true
    }

    /// Apply a contact entry synced from an own linked
    /// device (accept on the phone unlocks the tablet;
    /// block on either blocks everywhere). Last writer
    /// wins by `updated_millis`; an equal-or-older entry
    /// changes nothing, so sync echoes terminate. Returns
    /// true when the entry was applied.
    pub fn apply_synced_entry(&mut self, mut entry: ContactEntry) -> bool {
        if entry.peer_id.is_empty() || entry.peer_id.len() > 512 {
            return false;
        }
        // A far-future timestamp would win last-writer-wins
        // forever, freezing this contact against every later
        // sync (including a block). Clamp to now: the entry
        // still applies, it just cannot poison the future.
        entry.updated_millis = entry.updated_millis.min(now_millis());
        entry.display_name = clean(entry.display_name.as_deref(), MAX_CONTACT_NAME_CHARS);
        entry.greeting = clean(entry.greeting.as_deref(), MAX_CONTACT_GREETING_CHARS);
        // The crossed marker is only meaningful on a live
        // outgoing entry with the peer pair recorded; a
        // synced settled entry must not resurrect an Accept
        // surface on this device.
        if entry.state != ContactState::PendingOutgoing
            || entry.peer_request_id.is_none()
            || entry.peer_conversation_id.is_none()
        {
            entry.crossed_incoming = false;
        }
        if let Some(existing) = self.entries.get(&entry.peer_id)
            && existing.updated_millis >= entry.updated_millis
        {
            return false;
        }
        self.entries.insert(entry.peer_id.clone(), entry);
        true
    }

    /// Unblock: forget the relationship entirely, so a fresh
    /// request (either direction) starts clean.
    pub fn unblock(&mut self, peer_id: &str) -> bool {
        if self.state(peer_id) == Some(ContactState::Blocked) {
            self.entries.remove(peer_id);
            true
        } else {
            false
        }
    }

    /// Forget one entry entirely (delete / unblock): a later
    /// genuine request must surface as fresh, never replay
    /// against a surviving `Accepted`/`PendingOutgoing`/`Declined`
    /// row. Returns true when an entry was removed.
    pub fn forget(&mut self, peer_id: &str) -> bool {
        self.entries.remove(peer_id).is_some()
    }

    /// Explicit re-add of a still-pending outgoing request:
    /// rotate the request id. A silent decline on the peer
    /// leaves this side `PendingOutgoing` forever, and the
    /// peer's exact-id replay guard rejects the old id
    /// forever; only a fresh id can surface again. Other
    /// states return `None` (`Accepted` heals, `Declined`
    /// already mints fresh in `request_with_conversation`).
    pub fn rotate_pending_outgoing(
        &mut self,
        local_peer_id: &str,
        peer_id: &str,
        display_name: Option<&str>,
        conversation_id: Uuid,
    ) -> Option<ContactFrame> {
        let entry = self.entries.get_mut(peer_id)?;
        if entry.state != ContactState::PendingOutgoing || conversation_id.is_nil() {
            return None;
        }
        entry.request_id = Uuid::now_v7();
        entry.conversation_id = conversation_id;
        entry.peer_request_id = None;
        entry.peer_conversation_id = None;
        entry.crossed_incoming = false;
        entry.updated_millis = now_millis();
        Some(ContactFrame {
            action: ContactAction::Request,
            request_id: entry.request_id,
            peer_id: local_peer_id.to_string(),
            conversation_id: entry.conversation_id,
            display_name: clean(display_name, MAX_CONTACT_NAME_CHARS),
            greeting: None,
            created_millis: entry.updated_millis,
            crossed_request_id: None,
            crossed_conversation_id: None,
        })
    }

    /// Apply a frame received from `envelope_sender` (the
    /// authenticated ratchet peer). A frame claiming a different
    /// `peer_id` is ignored, never trusted.
    pub fn apply_remote_frame(
        &mut self,
        envelope_sender: &str,
        frame: &ContactFrame,
    ) -> ContactOutcome {
        self.apply_remote_frame_canonical(envelope_sender, envelope_sender, frame)
    }

    /// urgent-rx-p13-surface-fix: canonical-aware variant.
    /// `envelope_sender` is the authenticated device that
    /// sent the frame (the frame must name it exactly);
    /// `canonical_peer_id` is the identity that device
    /// belongs to (from the verified signed device list)
    /// and is the book key transitioned. A sibling-device
    /// request therefore crosses/declines/heals against the
    /// identity entry instead of creating a spurious device
    /// entry that re-notifies, losing a canonical crossed
    /// accept, or resurrecting a canonical decline. A
    /// legacy entry keyed by the device alone migrates to
    /// the identity first, so the relationship never splits.
    #[expect(clippy::too_many_lines)]
    pub fn apply_remote_frame_canonical(
        &mut self,
        envelope_sender: &str,
        canonical_peer_id: &str,
        frame: &ContactFrame,
    ) -> ContactOutcome {
        let peer_id = if canonical_peer_id.is_empty() {
            envelope_sender.to_string()
        } else {
            canonical_peer_id.to_string()
        };
        if frame.peer_id != envelope_sender {
            return ContactOutcome::Ignored {
                peer_id,
                reason: "frame peer does not match authenticated sender",
            };
        }
        if peer_id != envelope_sender
            && !self.entries.contains_key(&peer_id)
            && let Some(mut entry) = self.entries.remove(envelope_sender)
        {
            entry.peer_id.clone_from(&peer_id);
            self.entries.insert(peer_id.clone(), entry);
        }
        if self.state(&peer_id) == Some(ContactState::Blocked)
            && frame.action != ContactAction::Block
        {
            return ContactOutcome::Ignored {
                peer_id,
                reason: "peer is blocked",
            };
        }
        match frame.action {
            ContactAction::Request => self.apply_remote_request(frame, &peer_id),
            ContactAction::Accept => {
                let Some(entry) = self.entries.get_mut(&peer_id) else {
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "accept for unknown peer",
                    };
                };
                match entry.state {
                    ContactState::PendingOutgoing
                        if frame.request_id == entry.request_id
                            && frame.conversation_id == entry.conversation_id =>
                    {
                        // Accept is enough: unlock now. The
                        // conversation is the one we proposed.
                        entry.state = ContactState::Accepted;
                        entry.crossed_incoming = false;
                        entry.updated_millis = now_millis();
                        ContactOutcome::Accepted {
                            peer_id,
                            conversation_id: entry.conversation_id,
                        }
                    }
                    ContactState::PendingOutgoing
                        if frame.crossed_request_id == Some(entry.request_id)
                            && frame.crossed_conversation_id == Some(entry.conversation_id) =>
                    {
                        // Crossed-request accept: the peer
                        // crossed-accepted our request, but
                        // convergence kept *their* request /
                        // conversation pair as the agreed one
                        // (our own request to them may never
                        // have arrived — both invite-added).
                        // The crossed binding proves this
                        // accept answers the exact request we
                        // are waiting on, so adopting the
                        // agreed pair is not a substitution:
                        // a stale crossed accept binds to a
                        // superseded pair and falls through
                        // to stale-ignored below.
                        entry.peer_request_id = Some(entry.request_id);
                        entry.peer_conversation_id = Some(entry.conversation_id);
                        entry.request_id = frame.request_id;
                        entry.conversation_id = frame.conversation_id;
                        entry.state = ContactState::Accepted;
                        entry.crossed_incoming = false;
                        entry.updated_millis = now_millis();
                        ContactOutcome::Accepted {
                            peer_id,
                            conversation_id: entry.conversation_id,
                        }
                    }
                    ContactState::PendingOutgoing => {
                        // The accept must echo the request it
                        // accepts, conversation included (or
                        // bind to it via the crossed pair):
                        // adopting a substituted conversation
                        // id would unlock messaging into a
                        // conversation the requester never
                        // proposed (cross-conversation
                        // injection).
                        ContactOutcome::Ignored {
                            peer_id,
                            reason: "stale accept for a superseded request",
                        }
                    }
                    ContactState::Accepted => ContactOutcome::Ignored {
                        peer_id,
                        reason: "already accepted",
                    },
                    _ => ContactOutcome::Ignored {
                        peer_id,
                        reason: "accept without a pending outgoing request",
                    },
                }
            }
            ContactAction::Decline => {
                let Some(entry) = self.entries.get_mut(&peer_id) else {
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "decline for unknown peer",
                    };
                };
                if entry.state == ContactState::PendingOutgoing
                    && (frame.request_id != entry.request_id
                        || frame.conversation_id != entry.conversation_id)
                {
                    ContactOutcome::Ignored {
                        peer_id,
                        reason: "stale decline for a superseded request",
                    }
                } else if entry.state == ContactState::PendingOutgoing {
                    entry.state = ContactState::Declined;
                    entry.crossed_incoming = false;
                    entry.updated_millis = now_millis();
                    ContactOutcome::Declined { peer_id }
                } else {
                    ContactOutcome::Ignored {
                        peer_id,
                        reason: "decline without a pending outgoing request",
                    }
                }
            }
            ContactAction::Block => {
                // They blocked us: messaging locks. Only a block
                // bound to the live request counts: an unbound or
                // replayed block frame must not lock an accepted
                // contact, and a block from a peer we have no
                // relationship with creates no entry (unbounded
                // spam entries from strangers).
                let Some(entry) = self.entries.get_mut(&peer_id) else {
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "block for unknown peer",
                    };
                };
                if frame.request_id != entry.request_id {
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "stale block for a superseded request",
                    };
                }
                if entry.state == ContactState::Blocked {
                    // Our own block stands.
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "peer already blocked by us",
                    };
                }
                entry.state = ContactState::Declined;
                entry.crossed_incoming = false;
                entry.updated_millis = now_millis();
                ContactOutcome::Blocked { peer_id }
            }
        }
    }

    /// `book_peer_id` is the canonical identity key (see
    /// `apply_remote_frame_canonical`); the frame itself
    /// names the sending device, already authenticated.
    fn apply_remote_request(&mut self, frame: &ContactFrame, book_peer_id: &str) -> ContactOutcome {
        let peer_id = book_peer_id.to_string();
        // A replay of the exact request we already declined
        // (mailbox re-delivery, captured frame) must not
        // resurrect it as pending; a genuine re-request carries
        // a fresh request id and is allowed below.
        if self.state(&peer_id) == Some(ContactState::Declined)
            && self
                .entries
                .get(&peer_id)
                .is_some_and(|entry| entry.request_id == frame.request_id)
        {
            return ContactOutcome::Ignored {
                peer_id,
                reason: "replay of a declined request",
            };
        }
        match self.state(&peer_id) {
            Some(ContactState::Accepted) => {
                // Retransmitted request from a peer still
                // waiting on our accept: remember the exact
                // pair they are waiting on so the re-sent
                // accept binds to it (crossed pair), even if
                // it is newer than the pair we crossed on.
                if let Some(entry) = self.entries.get_mut(&peer_id)
                    && entry.request_id != frame.request_id
                {
                    entry.peer_request_id = Some(frame.request_id);
                    entry.peer_conversation_id = Some(frame.conversation_id);
                }
                ContactOutcome::Ignored {
                    peer_id,
                    reason: "already accepted",
                }
            }
            Some(ContactState::PendingIncoming) => {
                // Duplicate / re-sent request: adopt its ids so
                // our accept echoes the request the peer is
                // actually waiting on, refresh name/greeting.
                // ANR slice D: only touch the entry (and its
                // updated_millis) when something actually
                // differs — an identical retransmit used to
                // look like a book change every round, so the
                // app rewrote the encrypted book, re-synced
                // own devices and rebuilt the UI per duplicate
                // on both phones.
                if let Some(entry) = self.entries.get_mut(&peer_id) {
                    let display_name = clean(frame.display_name.as_deref(), MAX_CONTACT_NAME_CHARS);
                    let greeting = clean(frame.greeting.as_deref(), MAX_CONTACT_GREETING_CHARS);
                    if entry.request_id != frame.request_id
                        || entry.conversation_id != frame.conversation_id
                        || entry.display_name != display_name
                        || entry.greeting != greeting
                    {
                        entry.request_id = frame.request_id;
                        entry.conversation_id = frame.conversation_id;
                        entry.display_name = display_name;
                        entry.greeting = greeting;
                        entry.updated_millis = now_millis();
                    }
                }
                ContactOutcome::Ignored {
                    peer_id,
                    reason: "request already pending",
                }
            }
            Some(ContactState::PendingOutgoing) => {
                // Crossed requests: both sides asked. This
                // used to auto-accept silently — no
                // PendingIncoming, no notification, no Accept
                // button (user report). Now the peer's pair
                // is recorded under the crossed marker and
                // the request surfaces for an explicit
                // Accept/Decline exactly like a plain
                // incoming request; convergence on the
                // smaller pair happens at the Accept tap
                // (`converge_crossed`), so both devices
                // still land on one conversation.
                let entry = self.entries.get_mut(&peer_id).expect("entry exists");
                let display_name = clean(frame.display_name.as_deref(), MAX_CONTACT_NAME_CHARS);
                let greeting = clean(frame.greeting.as_deref(), MAX_CONTACT_GREETING_CHARS);
                if entry.crossed_incoming
                    && entry.peer_request_id == Some(frame.request_id)
                    && entry.peer_conversation_id == Some(frame.conversation_id)
                    && entry.display_name == display_name
                    && entry.greeting == greeting
                {
                    // Identical retransmit of the crossed
                    // request already awaiting our decision:
                    // no book change (the app re-notifies
                    // behind its renotify gate).
                    return ContactOutcome::Ignored {
                        peer_id,
                        reason: "crossed request already pending",
                    };
                }
                entry.peer_request_id = Some(frame.request_id);
                entry.peer_conversation_id = Some(frame.conversation_id);
                entry.crossed_incoming = true;
                entry.display_name = display_name;
                entry.greeting = greeting;
                entry.updated_millis = now_millis();
                ContactOutcome::RequestReceived { peer_id }
            }
            _ => {
                self.entries.insert(
                    peer_id.clone(),
                    ContactEntry {
                        peer_id: peer_id.clone(),
                        state: ContactState::PendingIncoming,
                        request_id: frame.request_id,
                        conversation_id: frame.conversation_id,
                        display_name: clean(frame.display_name.as_deref(), MAX_CONTACT_NAME_CHARS),
                        greeting: clean(frame.greeting.as_deref(), MAX_CONTACT_GREETING_CHARS),
                        updated_millis: now_millis(),
                        peer_request_id: None,
                        peer_conversation_id: None,
                        crossed_incoming: false,
                    },
                );
                ContactOutcome::RequestReceived { peer_id }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synced_entry_is_last_writer_wins() {
        let entry = |state, updated_millis| ContactEntry {
            peer_id: "bob".into(),
            state,
            request_id: Uuid::now_v7(),
            conversation_id: Uuid::now_v7(),
            display_name: None,
            greeting: None,
            updated_millis,
            peer_request_id: None,
            peer_conversation_id: None,
            crossed_incoming: false,
        };
        let mut book = ContactBook::new();
        assert!(book.apply_synced_entry(entry(ContactState::PendingIncoming, 10)));
        assert!(book.apply_synced_entry(entry(ContactState::Accepted, 20)));
        assert!(book.can_message("bob"));
        // Stale echo cannot resurrect the pending state.
        assert!(!book.apply_synced_entry(entry(ContactState::PendingIncoming, 10)));
        assert!(book.can_message("bob"));
        assert!(book.apply_synced_entry(entry(ContactState::Blocked, 30)));
        assert!(!book.can_message("bob"));
    }

    #[test]
    fn request_accept_unlocks_both_sides_no_second_verify() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice
            .request("alice", "bob", Some("Alice"), Some("hi"))
            .unwrap();
        assert!(!alice.can_message("bob"));
        assert_eq!(
            bob.apply_remote_frame("alice", &req),
            ContactOutcome::RequestReceived {
                peer_id: "alice".into()
            }
        );
        assert!(!bob.can_message("alice"));
        assert_eq!(bob.pending_incoming().len(), 1);
        let accept = bob.accept("bob", "alice").unwrap();
        assert!(bob.can_message("alice"), "accepter unlocks immediately");
        let outcome = alice.apply_remote_frame("bob", &accept);
        assert!(alice.can_message("bob"), "accept alone unlocks requester");
        // Same conversation on both devices.
        let ContactOutcome::Accepted {
            conversation_id, ..
        } = outcome
        else {
            panic!("expected Accepted, got {outcome:?}");
        };
        assert_eq!(conversation_id, bob.get("alice").unwrap().conversation_id);
        assert_eq!(conversation_id, req.conversation_id);
    }

    #[test]
    fn decline_then_rerequest_and_block_drops_requests() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice.request("alice", "bob", None, None).unwrap();
        bob.apply_remote_frame("alice", &req);
        let decline = bob.decline("bob", "alice").unwrap();
        assert_eq!(
            alice.apply_remote_frame("bob", &decline),
            ContactOutcome::Declined {
                peer_id: "bob".into()
            }
        );
        assert!(!alice.can_message("bob"));
        // Re-request after decline is allowed, fresh request id.
        let req2 = alice.request("alice", "bob", None, None).unwrap();
        assert_ne!(req2.request_id, req.request_id);
        bob.apply_remote_frame("alice", &req2);
        assert_eq!(bob.state("alice"), Some(ContactState::PendingIncoming));
        // Block: further requests are dropped.
        bob.block("bob", "alice");
        let req3 = alice.request("alice", "bob", None, None).unwrap();
        assert!(matches!(
            bob.apply_remote_frame("alice", &req3),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(bob.state("alice"), Some(ContactState::Blocked));
        assert!(bob.unblock("alice"));
        assert_eq!(bob.state("alice"), None);
    }

    #[test]
    fn crossed_requests_surface_marker_then_accept_converges_conversation() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req_a = alice.request("alice", "bob", None, None).unwrap();
        let req_b = bob.request("bob", "alice", None, None).unwrap();
        // No silent auto-accept: each crossed request
        // surfaces as a request awaiting an explicit tap,
        // marker set on the outgoing entry.
        assert!(matches!(
            alice.apply_remote_frame("bob", &req_b),
            ContactOutcome::RequestReceived { .. }
        ));
        assert!(matches!(
            bob.apply_remote_frame("alice", &req_a),
            ContactOutcome::RequestReceived { .. }
        ));
        assert!(!alice.can_message("bob") && !bob.can_message("alice"));
        assert!(alice.get("bob").unwrap().crossed_incoming);
        assert!(bob.get("alice").unwrap().crossed_incoming);
        assert_eq!(alice.state("bob"), Some(ContactState::PendingOutgoing));
        // Identical retransmit: ignored, marker stands.
        assert!(matches!(
            alice.apply_remote_frame("bob", &req_b),
            ContactOutcome::Ignored { .. }
        ));
        assert!(alice.get("bob").unwrap().crossed_incoming);
        // Alice taps Accept: convergence on the smaller
        // pair happens now, and Bob unlocks on the frame.
        let accept = alice.accept("alice", "bob").unwrap();
        assert!(alice.can_message("bob"));
        assert!(!alice.get("bob").unwrap().crossed_incoming);
        assert!(matches!(
            bob.apply_remote_frame("alice", &accept),
            ContactOutcome::Accepted { .. }
        ));
        assert!(bob.can_message("alice"));
        assert!(!bob.get("alice").unwrap().crossed_incoming);
        assert_eq!(
            alice.get("bob").unwrap().conversation_id,
            bob.get("alice").unwrap().conversation_id,
            "crossed requests converge on one conversation"
        );
        // Conversation follows the smaller *request* id.
        let expected = if req_a.request_id < req_b.request_id {
            req_a.conversation_id
        } else {
            req_b.conversation_id
        };
        assert_eq!(alice.get("bob").unwrap().conversation_id, expected);
    }

    #[test]
    fn crossed_decline_echoes_peer_pair_and_replay_stays_declined() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        alice.request("alice", "bob", None, None).unwrap();
        let req_b = bob.request("bob", "alice", None, None).unwrap();
        assert!(matches!(
            alice.apply_remote_frame("bob", &req_b),
            ContactOutcome::RequestReceived { .. }
        ));
        let decline = alice.decline("alice", "bob").unwrap();
        assert_eq!(decline.request_id, req_b.request_id);
        assert_eq!(decline.conversation_id, req_b.conversation_id);
        assert_eq!(alice.state("bob"), Some(ContactState::Declined));
        assert!(!alice.get("bob").unwrap().crossed_incoming);
        // Bob's book accepts the decline (echoes his pair).
        assert!(matches!(
            bob.apply_remote_frame("alice", &decline),
            ContactOutcome::Declined { .. }
        ));
        // A re-delivery of Bob's declined request must not
        // resurrect a pending surface on Alice.
        assert!(matches!(
            alice.apply_remote_frame("bob", &req_b),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(alice.state("bob"), Some(ContactState::Declined));
    }

    #[test]
    fn explicit_readd_rotates_pending_id_and_forget_clears() {
        let mut bob = ContactBook::new();
        let first = bob.request("bob", "alice", None, None).unwrap();
        // Background re-fire keeps the id.
        let again = bob.request("bob", "alice", None, None).unwrap();
        assert_eq!(again.request_id, first.request_id);
        // Explicit re-add rotates: silent-decline replay
        // guard on the peer rejects the old id forever.
        let rotated = bob
            .rotate_pending_outgoing("bob", "alice", None, Uuid::from_u128(9))
            .expect("pending rotates");
        assert_ne!(rotated.request_id, first.request_id);
        assert_eq!(rotated.conversation_id, Uuid::from_u128(9));
        // Forget (delete/unblock) clears the entry so a
        // fresh request surfaces instead of replaying.
        assert!(bob.forget("alice"));
        assert_eq!(bob.state("alice"), None);
        assert!(!bob.forget("alice"));
        assert!(
            bob.rotate_pending_outgoing("bob", "alice", None, Uuid::from_u128(9))
                .is_none()
        );
    }

    #[test]
    fn crossed_accept_reaches_invite_add_peer_whose_request_never_arrived() {
        // Both invite-add each other. Only Bob's request
        // reaches Alice; Alice's own request is lost. Alice
        // crossed-accepts (keeping her smaller request /
        // conversation ids) and answers with an accept —
        // Bob must unlock on it, not stale-ignore it forever
        // while his retransmitted request re-elicits the
        // same mismatched accept.
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        alice.request("alice", "bob", None, None).unwrap();
        bob.request("bob", "alice", None, None).unwrap();
        // Deterministic ids: Alice's request sorts first, so
        // crossed convergence keeps Alice's pair.
        alice.entries.get_mut("bob").unwrap().request_id = Uuid::from_u128(1);
        alice.entries.get_mut("bob").unwrap().conversation_id = Uuid::from_u128(10);
        bob.entries.get_mut("alice").unwrap().request_id = Uuid::from_u128(2);
        bob.entries.get_mut("alice").unwrap().conversation_id = Uuid::from_u128(20);
        let req_b = bob.request("bob", "alice", None, None).unwrap();
        assert!(matches!(
            alice.apply_remote_frame("bob", &req_b),
            ContactOutcome::RequestReceived { .. }
        ));
        // Alice taps Accept on the surfaced crossed request.
        alice.accept("alice", "bob").unwrap();
        // The app's crossed-accept reply (and its re-send on
        // Bob's retransmitted request) is accept_frame_for.
        for _ in 0..2 {
            let accept = alice.accept_frame_for("alice", "bob").unwrap();
            bob.apply_remote_frame("alice", &accept);
            if bob.can_message("alice") {
                break;
            }
            // Bob retransmits his request; Alice (already
            // accepted) ignores it and re-sends the accept.
            let again = bob.request("bob", "alice", None, None).unwrap();
            assert!(matches!(
                alice.apply_remote_frame("bob", &again),
                ContactOutcome::Ignored { .. }
            ));
        }
        assert!(
            bob.can_message("alice"),
            "crossed accept must unlock the invite-add peer"
        );
        assert_eq!(
            bob.get("alice").unwrap().conversation_id,
            Uuid::from_u128(10),
            "both sides converge on the crossed conversation"
        );
        assert_eq!(
            alice.get("bob").unwrap().conversation_id,
            bob.get("alice").unwrap().conversation_id
        );
    }

    #[test]
    fn forged_peer_id_and_stale_accept_are_ignored() {
        let mut bob = ContactBook::new();
        let mut alice = ContactBook::new();
        let req = alice.request("alice", "bob", None, None).unwrap();
        // Mallory replays Alice's frame over her own ratchet.
        assert!(matches!(
            bob.apply_remote_frame("mallory", &req),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(bob.state("alice"), None);
        // Accept with no outgoing request does not unlock.
        let fake_accept = ContactFrame {
            action: ContactAction::Accept,
            request_id: Uuid::now_v7(),
            peer_id: "mallory".into(),
            conversation_id: Uuid::now_v7(),
            display_name: None,
            greeting: None,
            created_millis: 1,
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        assert!(matches!(
            bob.apply_remote_frame("mallory", &fake_accept),
            ContactOutcome::Ignored { .. }
        ));
        assert!(!bob.can_message("mallory"));
    }

    #[test]
    fn stale_accept_after_rerequest_does_not_unlock() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req1 = alice.request("alice", "bob", None, None).unwrap();
        bob.apply_remote_frame("alice", &req1);
        let decline = bob.decline("bob", "alice").unwrap();
        alice.apply_remote_frame("bob", &decline);
        let req2 = alice.request("alice", "bob", None, None).unwrap();
        // A delayed accept for the declined first request must
        // not unlock the fresh request.
        let stale_accept = ContactFrame {
            action: ContactAction::Accept,
            request_id: req1.request_id,
            peer_id: "bob".into(),
            conversation_id: req1.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: 1,
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        assert!(matches!(
            alice.apply_remote_frame("bob", &stale_accept),
            ContactOutcome::Ignored { .. }
        ));
        assert!(!alice.can_message("bob"));
        // The real accept for req2 unlocks (accept is enough).
        bob.apply_remote_frame("alice", &req2);
        let accept = bob.accept("bob", "alice").unwrap();
        assert_eq!(accept.request_id, req2.request_id);
        alice.apply_remote_frame("bob", &accept);
        assert!(alice.can_message("bob"));
    }

    #[test]
    fn accept_cannot_substitute_conversation_and_stale_block_is_ignored() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice.request("alice", "bob", None, None).unwrap();
        bob.apply_remote_frame("alice", &req);
        let mut accept = bob.accept("bob", "alice").unwrap();
        // Accept echoing the request id but substituting another
        // conversation must not unlock that conversation.
        accept.conversation_id = Uuid::now_v7();
        assert!(matches!(
            alice.apply_remote_frame("bob", &accept),
            ContactOutcome::Ignored { .. }
        ));
        assert!(!alice.can_message("bob"));
        // The genuine accept unlocks the proposed conversation.
        accept.conversation_id = req.conversation_id;
        assert!(matches!(
            alice.apply_remote_frame("bob", &accept),
            ContactOutcome::Accepted { .. }
        ));
        // A block bound to some other request (replay/forgery)
        // does not lock the accepted contact.
        let stale_block = ContactFrame {
            action: ContactAction::Block,
            request_id: Uuid::now_v7(),
            peer_id: "bob".into(),
            conversation_id: req.conversation_id,
            display_name: None,
            greeting: None,
            created_millis: 1,
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        assert!(matches!(
            alice.apply_remote_frame("bob", &stale_block),
            ContactOutcome::Ignored { .. }
        ));
        assert!(alice.can_message("bob"));
        // A block from a stranger creates no entry.
        let mut stranger_block = stale_block.clone();
        stranger_block.peer_id = "mallory".into();
        assert!(matches!(
            alice.apply_remote_frame("mallory", &stranger_block),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(alice.state("mallory"), None);
    }

    #[test]
    fn replayed_declined_request_does_not_resurrect() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice.request("alice", "bob", None, None).unwrap();
        bob.apply_remote_frame("alice", &req);
        bob.decline("bob", "alice").unwrap();
        assert!(matches!(
            bob.apply_remote_frame("alice", &req),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(bob.state("alice"), Some(ContactState::Declined));
    }

    #[test]
    fn identical_duplicate_request_changes_nothing() {
        // ANR slice D: an identical retransmit must leave
        // the book byte-identical so the app can skip the
        // store write / own-device sync / UI rebuild; a
        // duplicate carrying new ids still adopts them.
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice
            .request("alice", "bob", Some("Alice"), Some("hi"))
            .unwrap();
        bob.apply_remote_frame("alice", &req);
        let before = bob.clone();
        assert!(matches!(
            bob.apply_remote_frame("alice", &req),
            ContactOutcome::Ignored { .. }
        ));
        assert_eq!(bob, before, "identical duplicate is a no-op");
        let mut newer = req.clone();
        newer.request_id = Uuid::now_v7();
        newer.conversation_id = Uuid::now_v7();
        assert!(matches!(
            bob.apply_remote_frame("alice", &newer),
            ContactOutcome::Ignored { .. }
        ));
        assert_ne!(bob, before, "new ids are adopted");
        assert_eq!(bob.get("alice").unwrap().request_id, newer.request_id);
    }

    #[test]
    fn pending_outgoing_lists_retransmit_targets_and_accept_rebuilds() {
        let mut alice = ContactBook::new();
        let mut bob = ContactBook::new();
        let req = alice.request("alice", "bob", Some("Alice"), None).unwrap();
        // Retransmission round sees the pending request and
        // rebuilding it keeps the same ids.
        assert_eq!(alice.pending_outgoing().len(), 1);
        let again = alice.request("alice", "bob", Some("Alice"), None).unwrap();
        assert_eq!(again.request_id, req.request_id);
        assert_eq!(again.conversation_id, req.conversation_id);
        assert!(bob.accept_frame_for("bob", "alice").is_none());
        bob.apply_remote_frame("alice", &req);
        let accept = bob.accept("bob", "alice").unwrap();
        assert_eq!(
            bob.pending_outgoing(),
            [] as [&crate::contact::ContactEntry; 0]
        );
        // Lost accept: rebuilt frame echoes the same ids and
        // unlocks the requester.
        let rebuilt = bob.accept_frame_for("bob", "alice").unwrap();
        assert_eq!(rebuilt.request_id, accept.request_id);
        assert_eq!(rebuilt.conversation_id, accept.conversation_id);
        assert!(matches!(
            alice.apply_remote_frame("bob", &rebuilt),
            ContactOutcome::Accepted { .. }
        ));
        assert_eq!(
            alice.pending_outgoing(),
            [] as [&crate::contact::ContactEntry; 0]
        );
    }

    /// urgent-rx-p13-surface-fix: a request deposit/frame
    /// from a sibling device (`alice-tablet`) of a known
    /// identity (`alice`) must transition the canonical
    /// entry only — never create a spurious device entry
    /// (which re-notified), never lose a canonical crossed
    /// accept, and never resurrect a canonical decline.
    #[test]
    #[expect(clippy::too_many_lines)]
    fn canonical_sibling_request_transitions_identity_entry_only() {
        let seed = |state: ContactState, request_id: Uuid, conversation_id: Uuid| {
            let mut book = ContactBook::new();
            assert!(book.apply_synced_entry(ContactEntry {
                peer_id: "alice".into(),
                state,
                request_id,
                conversation_id,
                display_name: None,
                greeting: None,
                updated_millis: 1,
                peer_request_id: None,
                peer_conversation_id: None,
                crossed_incoming: false,
            }));
            book
        };
        let sibling_request = |request_id: Uuid, conversation_id: Uuid| ContactFrame {
            action: ContactAction::Request,
            request_id,
            peer_id: "alice-tablet".into(),
            conversation_id,
            display_name: Some("Alice".into()),
            greeting: None,
            created_millis: 1,
            crossed_request_id: None,
            crossed_conversation_id: None,
        };
        let (req, conv) = (Uuid::now_v7(), Uuid::now_v7());

        // Canonical Accepted: Ignored heal (caller re-sends
        // the lost accept), no device entry, and a newer
        // request pair is remembered for the accept binding.
        let mut book = seed(ContactState::Accepted, req, conv);
        let outcome =
            book.apply_remote_frame_canonical("alice-tablet", "alice", &sibling_request(req, conv));
        assert!(matches!(&outcome, ContactOutcome::Ignored { peer_id, .. } if peer_id == "alice"));
        assert!(
            book.get("alice-tablet").is_none(),
            "no spurious device entry"
        );
        assert_eq!(book.state("alice"), Some(ContactState::Accepted));
        let (req2, conv2) = (Uuid::now_v7(), Uuid::now_v7());
        let outcome = book.apply_remote_frame_canonical(
            "alice-tablet",
            "alice",
            &sibling_request(req2, conv2),
        );
        assert!(matches!(&outcome, ContactOutcome::Ignored { .. }));
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(
            book.get("alice").and_then(|e| e.peer_request_id),
            Some(req2),
            "heal accept binds to the pair the sibling waits on"
        );

        // Canonical PendingIncoming, same request: Ignored,
        // no device entry (surface layer dedupes notify).
        let mut book = seed(ContactState::PendingIncoming, req, conv);
        let outcome =
            book.apply_remote_frame_canonical("alice-tablet", "alice", &sibling_request(req, conv));
        assert!(matches!(&outcome, ContactOutcome::Ignored { peer_id, .. } if peer_id == "alice"));
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(book.state("alice"), Some(ContactState::PendingIncoming));
        assert_eq!(book.pending_incoming().len(), 1);

        // Canonical PendingOutgoing: crossed request marks
        // crossed_incoming on the identity (no silent
        // auto-accept; Accept surfaces for the user).
        let mut book = seed(ContactState::PendingOutgoing, req, conv);
        let outcome = book.apply_remote_frame_canonical(
            "alice-tablet",
            "alice",
            &sibling_request(req2, conv2),
        );
        assert!(
            matches!(&outcome, ContactOutcome::RequestReceived { peer_id } if peer_id == "alice"),
            "crossed request must surface, got {outcome:?}"
        );
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(book.state("alice"), Some(ContactState::PendingOutgoing));
        assert!(book.get("alice").is_some_and(|e| e.crossed_incoming));

        // Canonical Declined, same request: no resurrection.
        // A fresh request id is a genuine re-request and
        // lands on the identity.
        let mut book = seed(ContactState::Declined, req, conv);
        let outcome =
            book.apply_remote_frame_canonical("alice-tablet", "alice", &sibling_request(req, conv));
        assert!(matches!(&outcome, ContactOutcome::Ignored { .. }));
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(book.state("alice"), Some(ContactState::Declined));
        let outcome = book.apply_remote_frame_canonical(
            "alice-tablet",
            "alice",
            &sibling_request(req2, conv2),
        );
        assert!(
            matches!(&outcome, ContactOutcome::RequestReceived { peer_id } if peer_id == "alice")
        );
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(book.state("alice"), Some(ContactState::PendingIncoming));

        // Canonical Blocked: dropped, no device entry.
        let mut book = seed(ContactState::Blocked, req, conv);
        let outcome = book.apply_remote_frame_canonical(
            "alice-tablet",
            "alice",
            &sibling_request(req2, conv2),
        );
        assert!(matches!(&outcome, ContactOutcome::Ignored { .. }));
        assert!(book.get("alice-tablet").is_none());
        assert_eq!(book.state("alice"), Some(ContactState::Blocked));

        // Frame naming someone else is never re-attributed
        // to the canonical identity.
        let mut book = seed(ContactState::PendingOutgoing, req, conv);
        let mut forged = sibling_request(req2, conv2);
        forged.peer_id = "mallory".into();
        let outcome = book.apply_remote_frame_canonical("alice-tablet", "alice", &forged);
        assert!(matches!(&outcome, ContactOutcome::Ignored { .. }));
        assert_eq!(book.state("alice"), Some(ContactState::PendingOutgoing));
        assert!(book.get("alice-tablet").is_none());
        assert!(book.get("mallory").is_none());

        // Legacy book keyed by the sibling device only:
        // the entry migrates to the identity so the crossed
        // request surfaces there instead of splitting.
        let mut book = ContactBook::new();
        book.request("me", "alice-tablet", Some("Alice"), None)
            .unwrap();
        let outcome = book.apply_remote_frame_canonical(
            "alice-tablet",
            "alice",
            &sibling_request(req2, conv2),
        );
        assert!(
            matches!(&outcome, ContactOutcome::RequestReceived { peer_id } if peer_id == "alice")
        );
        assert!(book.get("alice-tablet").is_none(), "device entry migrated");
        assert_eq!(book.state("alice"), Some(ContactState::PendingOutgoing));
        assert!(book.get("alice").is_some_and(|e| e.crossed_incoming));
    }

    #[test]
    fn wire_round_trip_through_custom_frame() {
        let mut alice = ContactBook::new();
        let req = alice
            .request("alice", "bob", Some("Alice"), Some("hello"))
            .unwrap();
        let custom = req.to_custom_frame().unwrap();
        assert_eq!(custom.kind, CONTACT_REQUEST_KIND);
        assert_eq!(ContactFrame::from_custom_frame(&custom).unwrap(), Some(req));
        let other = CustomFrame {
            kind: "live_location".into(),
            payload_json: "{}".into(),
        };
        assert_eq!(ContactFrame::from_custom_frame(&other).unwrap(), None);
        // Book persists as JSON.
        let json = serde_json::to_string(&alice).unwrap();
        let back: ContactBook = serde_json::from_str(&json).unwrap();
        assert_eq!(back, alice);
    }
}
