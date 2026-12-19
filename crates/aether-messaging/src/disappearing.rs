//! Disappearing messages (Telegram round, 2026-12-02).
//!
//! Each conversation may carry a timer
//! ([`ConversationRecord::disappearing_timer_secs`]): new messages
//! sent in that conversation expire that long after they are sent
//! ([`Message::expires_at_millis`] /
//! [`MessageRecord::expires_at_millis`]). The sender assigns the
//! expiry when the message is created ([`assign_expiry`]); the
//! receiver trusts the sender's expiry because the message arrives
//! inside the ratchet-encrypted envelope, and a peer that tampers
//! with its own copy only deletes its own history.
//!
//! Expiry is enforced by a periodic sweep: [`sweep_expired`]
//! deletes the expired messages (row + search/media indexes)
//! through `Store::delete_message`; the app layer also removes
//! the media file when it lives under the app data directory
//! (never the sender's original photo elsewhere on disk).
//!
//! Timer changes sync to the peer with
//! [`DisappearingTimerFrame`] over the ratchet custom-frame
//! channel, Signal-style: one side changing the timer changes
//! it for both, so neither side's new messages silently keep
//! living under the old setting.
//!
//! [`MessageRecord::expires_at_millis`]: aether_store::records::MessageRecord::expires_at_millis

use aether_store::{Store, records::MessageRecord};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{MessagingError, Result, envelope::CustomFrame, types::Message};

/// Custom-frame kind for a disappearing-timer change.
pub const DISAPPEARING_TIMER_FRAME_KIND: &str = "disappearing_timer";

/// One side changed the conversation's disappearing timer.
/// Carried inside the ratchet-encrypted custom-frame channel,
/// so the sender is authenticated; the receiver applies the
/// same value locally (Signal behaviour) after validating it
/// exactly like a local change.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisappearingTimerFrame {
    /// Conversation whose timer changed.
    pub conversation_id: Uuid,
    /// New timer in seconds, `None` = off.
    pub timer_secs: Option<u64>,
}

impl DisappearingTimerFrame {
    /// Encode as a ratchet custom frame.
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: DISAPPEARING_TIMER_FRAME_KIND.to_string(),
            payload_json: serde_json::to_string(self)
                .map_err(|e| MessagingError::Invalid(e.to_string()))?,
        })
    }

    /// Decode a custom frame; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed timer payload.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != DISAPPEARING_TIMER_FRAME_KIND {
            return Ok(None);
        }
        serde_json::from_str(&frame.payload_json)
            .map(Some)
            .map_err(|e| MessagingError::Invalid(e.to_string()))
    }

    /// Apply the peer's timer change to the local store.
    /// Validation is identical to a local change: a forged or
    /// buggy peer cannot set a 0 or over-long timer here.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown conversation or an
    /// invalid timer value.
    pub fn apply(&self, store: &Store) -> Result<()> {
        set_timer(store, &self.conversation_id.to_string(), self.timer_secs)
    }
}

/// Disappearing-timer presets offered by the timer picker, in
/// seconds: 5 seconds, 1 minute, 1 hour, 1 day, 1 week.
pub const DISAPPEARING_TIMER_PRESETS_SECS: &[u64] = &[5, 60, 3_600, 86_400, 604_800];

/// Longest disappearing timer allowed: 1 week, the longest
/// preset. A longer timer is refused rather than silently clamped,
/// so the picker never shows a value the chat does not have.
pub const MAX_DISAPPEARING_TIMER_SECS: u64 = 604_800;

/// Set (or clear, with `None`) the disappearing timer for a
/// conversation. New messages sent afterwards expire
/// `timer_secs` after they are sent; messages already sent keep
/// whatever expiry they were given.
///
/// # Errors
///
/// Returns an error for an unknown conversation id, for a timer
/// of 0 (use `None` to disable), or for a timer longer than
/// [`MAX_DISAPPEARING_TIMER_SECS`].
pub fn set_timer(store: &Store, conversation_id: &str, timer_secs: Option<u64>) -> Result<()> {
    if let Some(secs) = timer_secs {
        if secs == 0 {
            return Err(MessagingError::Invalid(
                "disappearing timer must be positive (use None to disable)".to_string(),
            ));
        }
        if secs > MAX_DISAPPEARING_TIMER_SECS {
            return Err(MessagingError::Invalid(format!(
                "disappearing timer must be at most {MAX_DISAPPEARING_TIMER_SECS}s (1 week)"
            )));
        }
    }
    let Some(mut conversation) = store
        .list_conversations()?
        .into_iter()
        .find(|conversation| conversation.id == conversation_id)
    else {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    };
    conversation.disappearing_timer_secs = timer_secs;
    store.put_conversation(&conversation)?;
    Ok(())
}

/// The disappearing timer for a conversation, if one is set.
///
/// # Errors
///
/// Returns an error for an unknown conversation id.
pub fn timer_for(store: &Store, conversation_id: &str) -> Result<Option<u64>> {
    let Some(conversation) = store
        .list_conversations()?
        .into_iter()
        .find(|conversation| conversation.id == conversation_id)
    else {
        return Err(MessagingError::Invalid(format!(
            "unknown conversation: {conversation_id}"
        )));
    };
    Ok(conversation.disappearing_timer_secs)
}

/// Expiry for a message sent at `sent_millis` under `timer_secs`:
/// `sent + timer` (saturating, so a far-future send time never
/// wraps). `None` (timer off) means the message never expires.
#[must_use]
pub fn expiry_for(sent_millis: u64, timer_secs: Option<u64>) -> Option<u64> {
    timer_secs.map(|secs| sent_millis.saturating_add(secs.saturating_mul(1000)))
}

/// Assign the expiry to an outgoing message, from the
/// conversation's timer: `expires_at_millis = sent + timer`, or
/// `None` when the timer is off. Call this when the message is
/// created, before it is stored or sent, so the stored record and
/// the wire copy agree.
pub fn assign_expiry(message: &mut Message, timer_secs: Option<u64>) {
    message.expires_at_millis = expiry_for(message.sent_millis, timer_secs);
}

/// Whether a stored message has expired at `now_millis`. A
/// message with no expiry never expires; a message whose expiry
/// is exactly now has expired.
#[must_use]
pub fn is_expired(record: &MessageRecord, now_millis: u64) -> bool {
    record
        .expires_at_millis
        .is_some_and(|expiry| now_millis >= expiry)
}

/// Ids of all stored messages that have expired at `now_millis`,
/// in expiry order (earliest expiry first; ties broken by id, so
/// the result is deterministic regardless of store order). Pure
/// selection — this is the input to the sweep.
///
/// # Errors
///
/// Returns an error when the store cannot be read.
pub fn expired_message_ids(store: &Store, now_millis: u64) -> Result<Vec<String>> {
    let mut expired: Vec<MessageRecord> = store
        .list_messages()?
        .into_iter()
        .filter(|record| is_expired(record, now_millis))
        .collect();
    expired.sort_by(|a, b| {
        a.expires_at_millis
            .cmp(&b.expires_at_millis)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(expired.into_iter().map(|record| record.id).collect())
}

/// Sweep expired messages at `now_millis`: delete every due
/// message (row plus its search-word and media index entries,
/// via `Store::delete_message`) and return the ids that were
/// deleted, earliest expiry first. Calling it twice is safe:
/// the second call finds nothing left to delete.
///
/// The media *file* is the app layer's job (it knows the data
/// directory and must never delete a sender's original photo
/// outside it); callers that need the file gone read the
/// record before sweeping.
///
/// # Errors
///
/// Returns an error when the store cannot be read or a delete
/// fails.
pub fn sweep_expired(store: &Store, now_millis: u64) -> Result<Vec<String>> {
    let mut deleted = Vec::new();
    for id in expired_message_ids(store, now_millis)? {
        if store.delete_message(&id)? {
            deleted.push(id);
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_store::records::ConversationRecord;
    use uuid::Uuid;

    fn test_store() -> (Store, std::path::PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-disappearing-{}-{}.redb",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path, [77u8; 32]).unwrap();
        (store, path)
    }

    fn conversation(id: &str) -> ConversationRecord {
        ConversationRecord {
            id: id.to_string(),
            kind: "direct".to_string(),
            title: id.to_string(),
            members: vec!["peer-a".to_string()],
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        }
    }

    fn message(id: &str, conv: &str, sent: u64, expires: Option<u64>) -> MessageRecord {
        MessageRecord {
            id: id.to_string(),
            conversation_id: conv.to_string(),
            sender_id: "peer-a".to_string(),
            kind: "text".to_string(),
            body: "hello".to_string(),
            reply_to: None,
            media_id: None,
            sent_millis: sent,
            status: "sent".to_string(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: expires,
        }
    }

    #[test]
    fn timer_set_get_and_validation() {
        let (store, path) = test_store();
        store.put_conversation(&conversation("c1")).unwrap();
        assert_eq!(timer_for(&store, "c1").unwrap(), None);

        set_timer(&store, "c1", Some(3600)).unwrap();
        assert_eq!(timer_for(&store, "c1").unwrap(), Some(3600));
        // Clearing the timer disables disappearing messages.
        set_timer(&store, "c1", None).unwrap();
        assert_eq!(timer_for(&store, "c1").unwrap(), None);

        assert!(set_timer(&store, "c1", Some(0)).is_err());
        assert!(set_timer(&store, "c1", Some(MAX_DISAPPEARING_TIMER_SECS + 1)).is_err());
        assert!(set_timer(&store, "missing", Some(60)).is_err());
        assert!(timer_for(&store, "missing").is_err());
        // Every preset is a valid timer.
        for preset in DISAPPEARING_TIMER_PRESETS_SECS {
            set_timer(&store, "c1", Some(*preset)).unwrap();
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn expiry_assignment_on_send() {
        assert_eq!(expiry_for(1_000, None), None);
        assert_eq!(expiry_for(1_000, Some(5)), Some(6_000));
        assert_eq!(expiry_for(1_000, Some(3_600)), Some(3_601_000));
        // Saturating: a far-future send time never wraps.
        assert_eq!(expiry_for(u64::MAX, Some(60)), Some(u64::MAX));

        let mut msg = Message::text(Uuid::now_v7(), "peer-a".into(), "hi".into());
        msg.sent_millis = 10_000;
        assign_expiry(&mut msg, Some(60));
        assert_eq!(msg.expires_at_millis, Some(70_000));
        assign_expiry(&mut msg, None);
        assert_eq!(msg.expires_at_millis, None);
    }

    #[test]
    fn expired_selection_and_sweep() {
        let (store, path) = test_store();
        store
            .put_message(&message("m-expired", "c1", 1_000, Some(2_000)))
            .unwrap();
        store
            .put_message(&message("m-at-edge", "c1", 1_000, Some(5_000)))
            .unwrap();
        store
            .put_message(&message("m-live", "c1", 1_000, Some(9_000)))
            .unwrap();
        store
            .put_message(&message("m-forever", "c1", 1_000, None))
            .unwrap();

        // At 5_000: the 2_000 expiry is gone, the 5_000 expiry is
        // exactly due, the rest live.
        assert_eq!(
            expired_message_ids(&store, 5_000).unwrap(),
            vec!["m-expired".to_string(), "m-at-edge".to_string()]
        );
        assert_eq!(
            sweep_expired(&store, 5_000).unwrap(),
            vec!["m-expired".to_string(), "m-at-edge".to_string()]
        );
        // The sweep really deleted them: a second sweep is
        // empty and the live messages are untouched.
        assert_eq!(sweep_expired(&store, 5_000).unwrap(), Vec::<String>::new());
        assert!(store.get_message("m-expired").unwrap().is_none());
        assert!(store.get_message("m-live").unwrap().is_some());
        // Before any expiry, nothing is due.
        assert_eq!(expired_message_ids(&store, 1_999).unwrap().len(), 0);
        assert!(is_expired(&message("x", "c1", 0, Some(10)), 10));
        assert!(!is_expired(&message("x", "c1", 0, Some(10)), 9));
        assert!(!is_expired(&message("x", "c1", 0, None), u64::MAX));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn timer_frame_round_trip_and_apply_validation() {
        let (store, path) = test_store();
        let conversation_id = Uuid::now_v7();
        store
            .put_conversation(&conversation(&conversation_id.to_string()))
            .unwrap();
        let frame = DisappearingTimerFrame {
            conversation_id,
            timer_secs: Some(3600),
        };
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, DISAPPEARING_TIMER_FRAME_KIND);
        let decoded = DisappearingTimerFrame::from_custom_frame(&custom)
            .unwrap()
            .unwrap();
        decoded.apply(&store).unwrap();
        assert_eq!(
            timer_for(&store, &conversation_id.to_string()).unwrap(),
            Some(3600)
        );
        // A peer cannot push an invalid timer past validation.
        let forged = DisappearingTimerFrame {
            conversation_id,
            timer_secs: Some(0),
        };
        assert!(forged.apply(&store).is_err());
        let off = DisappearingTimerFrame {
            conversation_id,
            timer_secs: None,
        };
        off.apply(&store).unwrap();
        assert_eq!(
            timer_for(&store, &conversation_id.to_string()).unwrap(),
            None
        );
        let _ = std::fs::remove_file(&path);
    }
}
