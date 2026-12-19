//! View-once media (Signal-style).
//!
//! A view-once photo/video can be opened by the recipient
//! exactly once. Opening it burns the local copy (the app layer
//! deletes the media file) and sends the sender an
//! [`ViewOnceOpenedFrame`] receipt inside the ratchet-encrypted
//! custom-frame channel, so the sender's bubble can honestly
//! show "Opened" instead of guessing.
//!
//! Honest limits, stated plainly: view-once is a courtesy
//! control between cooperating clients, not DRM. A modified
//! client, a screenshot, or a second camera can keep the
//! media — exactly as on Signal. What this module guarantees
//! is the bookkeeping: one open, no re-open, no forged or
//! replayed "opened" receipt from anyone but the recipient,
//! and no thumbnail/preview path in the app layer.
//!
//! State lives in [`ViewOnceBook`], persisted by the app layer
//! in the encrypted store (never a plaintext side file).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{MessagingError, Result, envelope::CustomFrame};

/// Custom-frame kind for the view-once "opened" receipt.
pub const VIEW_ONCE_FRAME_KIND: &str = "view_once_opened";

/// Retention safety bound, not a feature cap: opened entries
/// are pruned first and a lifetime of view-once media fits
/// far below this; it only bounds a flooding peer minting
/// entry ids to grow the book without bound.
pub const MAX_VIEW_ONCE_ENTRIES: usize = 100_000;

/// Whether a media kind may be sent view-once. Signal allows
/// photos and videos only — never voice notes, files, GIFs or
/// stickers.
#[must_use]
pub fn view_once_eligible(kind: &str) -> bool {
    matches!(kind, "image" | "video")
}

/// Lifecycle of one view-once message on this device.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ViewOnceState {
    /// Sent or received, not opened yet.
    Unopened,
    /// Opened at this Unix-millis time; the media is burned.
    Opened {
        /// When it was opened.
        opened_millis: u64,
    },
}

/// One view-once message known to this device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ViewOnceEntry {
    /// Conversation the message belongs to.
    pub conversation_id: String,
    /// Peer id of the sender.
    pub sender_id: String,
    /// Media record id, if known yet.
    pub media_id: Option<String>,
    /// `true` when this device sent it (only the recipient may
    /// open it; the sender only receives the receipt).
    pub outgoing: bool,
    /// Open state.
    pub state: ViewOnceState,
}

/// The "opened" receipt, carried as a ratchet custom frame.
/// The receiver must check the authenticated frame sender is
/// the recipient of an outgoing entry before honouring it —
/// see [`ViewOnceBook::apply_opened_receipt`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ViewOnceOpenedFrame {
    /// Message that was opened (shared sender/receiver id).
    pub message_id: Uuid,
    /// Conversation it belongs to.
    pub conversation_id: Uuid,
    /// Unix millis when the recipient opened it.
    pub opened_millis: u64,
}

impl ViewOnceOpenedFrame {
    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: VIEW_ONCE_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds, an
    /// error for a malformed view-once payload.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is not a valid frame.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != VIEW_ONCE_FRAME_KIND {
            return Ok(None);
        }
        serde_json::from_str(&frame.payload_json)
            .map(Some)
            .map_err(|e| MessagingError::Invalid(e.to_string()))
    }
}

/// All view-once messages this device knows about, keyed by
/// message id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ViewOnceBook {
    entries: HashMap<String, ViewOnceEntry>,
}

impl ViewOnceBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a view-once message. Re-registering the same
    /// id never resets an opened entry back to unopened (a
    /// re-delivered header must not resurrect burned media).
    pub fn register(&mut self, message_id: &str, entry: ViewOnceEntry) {
        if let Some(existing) = self.entries.get_mut(message_id) {
            if existing.media_id.is_none() {
                existing.media_id = entry.media_id;
            }
            return;
        }
        if self.entries.len() >= MAX_VIEW_ONCE_ENTRIES {
            self.prune_opened();
        }
        if self.entries.len() < MAX_VIEW_ONCE_ENTRIES {
            self.entries.insert(message_id.to_string(), entry);
        }
    }

    /// The entry for a message, if it is view-once.
    #[must_use]
    pub fn entry(&self, message_id: &str) -> Option<&ViewOnceEntry> {
        self.entries.get(message_id)
    }

    /// Whether this message is view-once at all.
    #[must_use]
    pub fn is_view_once(&self, message_id: &str) -> bool {
        self.entries.contains_key(message_id)
    }

    /// Whether this device may open it now: incoming,
    /// unopened. The sender can never open their own copy
    /// (Signal behaviour), and an opened message stays burned.
    #[must_use]
    pub fn can_open(&self, message_id: &str) -> bool {
        self.entries
            .get(message_id)
            .is_some_and(|entry| !entry.outgoing && entry.state == ViewOnceState::Unopened)
    }

    /// Burn an incoming view-once message after opening it.
    /// Returns the receipt to send the sender, or `None` when
    /// it was not openable (already opened, outgoing, unknown)
    /// — a second open is refused, never silently allowed.
    pub fn mark_opened(
        &mut self,
        message_id: &str,
        opened_millis: u64,
    ) -> Option<ViewOnceOpenedFrame> {
        let entry = self.entries.get_mut(message_id)?;
        if entry.outgoing || entry.state != ViewOnceState::Unopened {
            return None;
        }
        entry.state = ViewOnceState::Opened { opened_millis };
        Some(ViewOnceOpenedFrame {
            message_id: Uuid::parse_str(message_id).ok()?,
            conversation_id: Uuid::parse_str(&entry.conversation_id).ok()?,
            opened_millis,
        })
    }

    /// Apply an "opened" receipt from `authenticated_sender`.
    /// Honoured only for an outgoing entry whose recipient is
    /// the frame sender — the sender of the media is us, so
    /// any other peer claiming "opened" is forged and ignored.
    /// Returns `true` when state changed.
    pub fn apply_opened_receipt(
        &mut self,
        authenticated_sender: &str,
        local_peer_id: &str,
        frame: &ViewOnceOpenedFrame,
    ) -> bool {
        if authenticated_sender == local_peer_id {
            return false;
        }
        let Some(entry) = self.entries.get_mut(&frame.message_id.to_string()) else {
            return false;
        };
        if !entry.outgoing
            || entry.sender_id != local_peer_id
            || entry.conversation_id != frame.conversation_id.to_string()
            || entry.state != ViewOnceState::Unopened
        {
            return false;
        }
        entry.state = ViewOnceState::Opened {
            opened_millis: frame.opened_millis,
        };
        true
    }

    /// Drop opened entries (oldest first) until under the cap.
    fn prune_opened(&mut self) {
        let mut opened: Vec<(u64, String)> = self
            .entries
            .iter()
            .filter_map(|(id, entry)| match entry.state {
                ViewOnceState::Opened { opened_millis } => Some((opened_millis, id.clone())),
                ViewOnceState::Unopened => None,
            })
            .collect();
        opened.sort();
        for (_, id) in opened {
            if self.entries.len() < MAX_VIEW_ONCE_ENTRIES {
                break;
            }
            self.entries.remove(&id);
        }
    }

    /// Number of entries (diagnostics/tests).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the book is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(outgoing: bool, sender: &str) -> ViewOnceEntry {
        ViewOnceEntry {
            conversation_id: Uuid::now_v7().to_string(),
            sender_id: sender.to_string(),
            media_id: Some("media-1".to_string()),
            outgoing,
            state: ViewOnceState::Unopened,
        }
    }

    #[test]
    fn only_photo_and_video_are_eligible() {
        assert!(view_once_eligible("image"));
        assert!(view_once_eligible("video"));
        for kind in ["voice", "file", "gif", "sticker", "text", "video_note"] {
            assert!(!view_once_eligible(kind), "{kind}");
        }
    }

    #[test]
    fn recipient_opens_exactly_once() {
        let id = Uuid::now_v7().to_string();
        let mut book = ViewOnceBook::new();
        book.register(&id, entry(false, "alice"));
        assert!(book.can_open(&id));
        let receipt = book.mark_opened(&id, 5_000).expect("first open");
        assert_eq!(receipt.opened_millis, 5_000);
        assert!(!book.can_open(&id));
        // Second open refused; re-register cannot resurrect.
        assert!(book.mark_opened(&id, 6_000).is_none());
        book.register(&id, entry(false, "alice"));
        assert!(!book.can_open(&id));
    }

    #[test]
    fn sender_cannot_open_own_copy_and_receipt_rules() {
        let id = Uuid::now_v7();
        let mut book = ViewOnceBook::new();
        let mut own = entry(true, "me");
        let conversation_id = own.conversation_id.clone();
        book.register(&id.to_string(), own.clone());
        assert!(!book.can_open(&id.to_string()));
        assert!(book.mark_opened(&id.to_string(), 1).is_none());

        let frame = ViewOnceOpenedFrame {
            message_id: id,
            conversation_id: Uuid::parse_str(&conversation_id).unwrap(),
            opened_millis: 7_000,
        };
        // Forged: we claim our own receipt; wrong conversation.
        assert!(!book.apply_opened_receipt("me", "me", &frame));
        let mut wrong = frame.clone();
        wrong.conversation_id = Uuid::now_v7();
        assert!(!book.apply_opened_receipt("bob", "me", &wrong));
        // Real recipient receipt applies once; replay is a no-op.
        assert!(book.apply_opened_receipt("bob", "me", &frame));
        assert!(!book.apply_opened_receipt("bob", "me", &frame));
        own.state = ViewOnceState::Opened {
            opened_millis: 7_000,
        };
        assert_eq!(book.entry(&id.to_string()), Some(&own));
    }

    #[test]
    fn frame_round_trip_and_other_kinds() {
        let frame = ViewOnceOpenedFrame {
            message_id: Uuid::now_v7(),
            conversation_id: Uuid::now_v7(),
            opened_millis: 42,
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, VIEW_ONCE_FRAME_KIND);
        assert_eq!(
            ViewOnceOpenedFrame::from_custom_frame(&custom).unwrap(),
            Some(frame)
        );
        let other = CustomFrame {
            kind: "typing".to_string(),
            payload_json: "{}".to_string(),
        };
        assert_eq!(
            ViewOnceOpenedFrame::from_custom_frame(&other).unwrap(),
            None
        );
        let malformed = CustomFrame {
            kind: VIEW_ONCE_FRAME_KIND.to_string(),
            payload_json: "nope".to_string(),
        };
        assert!(ViewOnceOpenedFrame::from_custom_frame(&malformed).is_err());
    }
}
