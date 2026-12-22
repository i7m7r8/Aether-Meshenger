//! Pinned messages (Telegram round, 2026-12-02).
//!
//! Pins live on the conversation record
//! (`ConversationRecord.pinned_message_ids`, in pin order). A
//! local pin/unpin updates the record and the session broadcasts
//! the whole list as a ratchet-encrypted [`PinStateFrame`] so
//! every member converges on the same list: last writer wins.
//! A received pin-state frame replaces the local list (message
//! ids the receiver does not know are dropped, so a peer cannot
//! pin phantom messages into a conversation).

use std::collections::HashSet;

use aether_store::Store;
use aether_store::records::{ConversationRecord, MessageRecord};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::PinStateFrame;
use crate::{MessagingError, Result, now_millis};

/// Clock-skew allowance for a remote pin state's
/// `updated_millis`: a frame dated further into the future
/// is dropped, never applied, so it cannot poison the
/// anti-replay watermark and block every later pin update.
const PIN_STATE_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

/// Newest pin state applied (or produced locally) for one
/// conversation. Last-writer-wins needs this watermark: a
/// re-delivered older pin state (mailbox copy landing after
/// a newer unpin) must not resurrect stale pins.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct PinWatermark {
    millis: u64,
    /// Produced by a local pin/unpin (so
    /// [`current_pin_state`] re-broadcasts that exact stamp)
    /// rather than applied from a peer.
    local: bool,
}

fn watermark_key(conversation_id: Uuid) -> String {
    format!("pin_state_watermark:{conversation_id}")
}

fn load_watermark(store: &Store, conversation_id: Uuid) -> Result<Option<PinWatermark>> {
    Ok(store.get_app_state(&watermark_key(conversation_id))?)
}

/// Record a local pin/unpin as the newest pin state,
/// strictly newer than anything applied so far, and return
/// its stamp for the broadcast frame.
fn bump_local_watermark(store: &Store, conversation_id: Uuid) -> Result<u64> {
    let previous = load_watermark(store, conversation_id)?.map_or(0, |mark| mark.millis);
    let millis = now_millis().max(previous.saturating_add(1));
    store.put_app_state(
        &watermark_key(conversation_id),
        &PinWatermark {
            millis,
            local: true,
        },
    )?;
    Ok(millis)
}

/// Load a conversation record, or an error naming it.
fn conversation(store: &Store, conversation_id: Uuid) -> Result<ConversationRecord> {
    store
        .get_conversation(&conversation_id.to_string())?
        .ok_or_else(|| MessagingError::Invalid(format!("unknown conversation {conversation_id}")))
}

/// The pinned message ids of a conversation, in pin order.
///
/// # Errors
///
/// Returns an error when the conversation is unknown.
pub fn pinned_ids(store: &Store, conversation_id: Uuid) -> Result<Vec<String>> {
    Ok(conversation(store, conversation_id)?.pinned_message_ids)
}

/// The current pin state of a conversation, for broadcasting
/// after a local pin/unpin.
///
/// # Errors
///
/// Returns an error when the conversation is unknown.
pub fn current_pin_state(store: &Store, conversation_id: Uuid) -> Result<PinStateFrame> {
    let pinned_message_ids = pinned_ids(store, conversation_id)?;
    // A locally produced state keeps its bump stamp (newer
    // than any peer state it superseded, even under clock
    // skew); otherwise stamp now.
    let updated_millis = match load_watermark(store, conversation_id)? {
        Some(mark) if mark.local => mark.millis,
        _ => now_millis(),
    };
    Ok(PinStateFrame {
        conversation_id,
        pinned_message_ids,
        updated_millis,
    })
}

/// Pin a message: append its id to the conversation's pin list
/// (a no-op when it is already pinned) and return the new list
/// in pin order.
///
/// # Errors
///
/// Returns an error when the conversation or the message is
/// unknown, or the message belongs to another conversation.
pub fn pin_message(store: &Store, conversation_id: Uuid, message_id: Uuid) -> Result<Vec<String>> {
    let mut record = conversation(store, conversation_id)?;
    let Some(message) = store.get_message(&message_id.to_string())? else {
        return Err(MessagingError::Invalid(format!(
            "unknown message {message_id}"
        )));
    };
    if message.conversation_id != conversation_id.to_string() {
        return Err(MessagingError::Invalid(format!(
            "message {message_id} is not in conversation {conversation_id}"
        )));
    }
    let id = message_id.to_string();
    if !record.pinned_message_ids.contains(&id) {
        record.pinned_message_ids.push(id);
        store.put_conversation(&record)?;
        bump_local_watermark(store, conversation_id)?;
    }
    Ok(record.pinned_message_ids)
}

/// Unpin a message: remove its id from the conversation's pin
/// list (a no-op when it is not pinned) and return the new list
/// in pin order.
///
/// # Errors
///
/// Returns an error when the conversation is unknown. Unpinning
/// an unknown message is a no-op (the id simply is not in the
/// list), not an error.
pub fn unpin_message(
    store: &Store,
    conversation_id: Uuid,
    message_id: Uuid,
) -> Result<Vec<String>> {
    let mut record = conversation(store, conversation_id)?;
    let id = message_id.to_string();
    if record.pinned_message_ids.contains(&id) {
        record.pinned_message_ids.retain(|pinned| pinned != &id);
        store.put_conversation(&record)?;
        bump_local_watermark(store, conversation_id)?;
    }
    Ok(record.pinned_message_ids)
}

/// The pinned messages of a conversation, in pin order. Stale
/// ids (messages since deleted) are skipped, not returned.
///
/// # Errors
///
/// Returns an error when the conversation is unknown.
pub fn list_pinned(store: &Store, conversation_id: Uuid) -> Result<Vec<MessageRecord>> {
    let mut pinned = Vec::new();
    for id in pinned_ids(store, conversation_id)? {
        if let Some(message) = store.get_message(&id)? {
            pinned.push(message);
        }
    }
    Ok(pinned)
}

/// Apply a pin-state frame received from a peer: replace the
/// conversation's pin list with the frame's, dropping ids for
/// messages the receiver does not know in this conversation.
/// Returns the applied list, in pin order.
///
/// # Errors
///
/// Returns an error when the conversation is unknown or the
/// store fails.
pub fn apply_remote_pin_state(store: &Store, frame: &PinStateFrame) -> Result<Vec<String>> {
    let mut record = conversation(store, frame.conversation_id)?;
    // Anti-replay / last-writer-wins: a stale or duplicate
    // state never overwrites a newer one, and a future-dated
    // state is dropped instead of poisoning the watermark.
    // Either way the current list stands and is returned.
    if frame.updated_millis > now_millis().saturating_add(PIN_STATE_MAX_SKEW_MILLIS) {
        return Ok(record.pinned_message_ids);
    }
    if let Some(mark) = load_watermark(store, frame.conversation_id)?
        && frame.updated_millis <= mark.millis
    {
        return Ok(record.pinned_message_ids);
    }
    let mut applied = Vec::new();
    // Dedupe through a set: pin lists are unlimited, and a
    // peer-supplied frame must not make applying it quadratic.
    let mut seen: HashSet<&str> = HashSet::new();
    for id in &frame.pinned_message_ids {
        if !seen.insert(id.as_str()) {
            continue;
        }
        // Only canonical message ids can be pinned; anything
        // else is dropped without a store lookup, so a frame
        // full of huge junk ids costs no per-id store work.
        if Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == *id)
            && let Some(message) = store.get_message(id)?
            && message.conversation_id == frame.conversation_id.to_string()
        {
            applied.push(id.clone());
        }
    }
    record.pinned_message_ids = applied;
    store.put_conversation(&record)?;
    store.put_app_state(
        &watermark_key(frame.conversation_id),
        &PinWatermark {
            millis: frame.updated_millis,
            local: false,
        },
    )?;
    Ok(record.pinned_message_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-pins-test-{name}-{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        (
            Arc::new(Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap()),
            path,
        )
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
    }

    fn put_conversation(store: &Store, id: Uuid) {
        store
            .put_conversation(&ConversationRecord {
                id: id.to_string(),
                kind: "group".to_string(),
                title: "group".to_string(),
                members: vec!["alice".to_string(), "bob".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
                folder: None,
                archived: false,
                disappearing_timer_secs: None,
                is_saved_messages: false,
                pinned_message_ids: Vec::new(),
            })
            .unwrap();
    }

    fn put_message(store: &Store, id: Uuid, conv: Uuid, body: &str) {
        store
            .put_message(&MessageRecord {
                id: id.to_string(),
                conversation_id: conv.to_string(),
                sender_id: "alice".to_string(),
                kind: "text".to_string(),
                body: body.to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: 1000,
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
    }

    #[test]
    fn pin_unpin_keep_order_and_dedupe() {
        let (store, path) = temp_store("order");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let m1 = Uuid::now_v7();
        let m2 = Uuid::now_v7();
        put_message(&store, m1, conv, "one");
        put_message(&store, m2, conv, "two");
        assert_eq!(pin_message(&store, conv, m1).unwrap(), vec![m1.to_string()]);
        assert_eq!(
            pin_message(&store, conv, m2).unwrap(),
            vec![m1.to_string(), m2.to_string()]
        );
        // Pinning again is a no-op, not a duplicate.
        assert_eq!(
            pin_message(&store, conv, m1).unwrap(),
            vec![m1.to_string(), m2.to_string()]
        );
        assert_eq!(
            unpin_message(&store, conv, m1).unwrap(),
            vec![m2.to_string()]
        );
        // Unpinning again is a no-op.
        assert_eq!(
            unpin_message(&store, conv, m1).unwrap(),
            vec![m2.to_string()]
        );
        assert_eq!(pinned_ids(&store, conv).unwrap(), vec![m2.to_string()]);
        cleanup(&path);
    }

    #[test]
    fn list_pinned_returns_messages_in_pin_order() {
        let (store, path) = temp_store("list");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let m1 = Uuid::now_v7();
        let m2 = Uuid::now_v7();
        put_message(&store, m1, conv, "one");
        put_message(&store, m2, conv, "two");
        pin_message(&store, conv, m2).unwrap();
        pin_message(&store, conv, m1).unwrap();
        let pinned = list_pinned(&store, conv).unwrap();
        assert_eq!(
            pinned.iter().map(|m| m.body.as_str()).collect::<Vec<_>>(),
            vec!["two", "one"]
        );
        cleanup(&path);
    }

    #[test]
    fn pin_rejects_unknown_conversation_message_and_wrong_conversation() {
        let (store, path) = temp_store("reject");
        let conv = Uuid::now_v7();
        let other = Uuid::now_v7();
        put_conversation(&store, conv);
        put_conversation(&store, other);
        let m1 = Uuid::now_v7();
        put_message(&store, m1, other, "elsewhere");
        assert!(pin_message(&store, Uuid::now_v7(), m1).is_err());
        assert!(pin_message(&store, conv, Uuid::now_v7()).is_err());
        let err = pin_message(&store, conv, m1).unwrap_err();
        assert!(
            err.to_string().contains("is not in conversation"),
            "error: {err}"
        );
        cleanup(&path);
    }

    #[test]
    fn remote_pin_state_replaces_and_drops_unknown_ids() {
        let (store, path) = temp_store("remote");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let m1 = Uuid::now_v7();
        let m2 = Uuid::now_v7();
        put_message(&store, m1, conv, "one");
        put_message(&store, m2, conv, "two");
        pin_message(&store, conv, m1).unwrap();
        // The peer's newer list replaces ours, drops the ghost id and
        // the duplicate, and keeps pin order.
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: vec![
                    m2.to_string(),
                    Uuid::now_v7().to_string(),
                    m2.to_string(),
                ],
                updated_millis: now_millis() + 1_000,
            },
        )
        .unwrap();
        assert_eq!(applied, vec![m2.to_string()]);
        assert_eq!(pinned_ids(&store, conv).unwrap(), vec![m2.to_string()]);
        // An empty list unpins everything.
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: Vec::new(),
                updated_millis: now_millis() + 2_000,
            },
        )
        .unwrap();
        assert_eq!(applied, [] as [String; 0]);
        assert_eq!(pinned_ids(&store, conv).unwrap(), [] as [String; 0]);
        // Unknown conversation is an error, not a silent drop.
        assert!(
            apply_remote_pin_state(
                &store,
                &PinStateFrame {
                    conversation_id: Uuid::now_v7(),
                    pinned_message_ids: vec![m1.to_string()],
                    updated_millis: 7,
                },
            )
            .is_err()
        );
        cleanup(&path);
    }

    #[test]
    fn stale_and_future_pin_states_never_overwrite_newer() {
        let (store, path) = temp_store("stale");
        let conv = Uuid::now_v7();
        put_conversation(&store, conv);
        let m1 = Uuid::now_v7();
        let m2 = Uuid::now_v7();
        put_message(&store, m1, conv, "one");
        put_message(&store, m2, conv, "two");
        let now = now_millis();
        // Newer state first (unpin-all at `now`), then a
        // re-delivered older state: pins stay cleared.
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: vec![m2.to_string()],
                updated_millis: now,
            },
        )
        .unwrap();
        assert_eq!(applied, vec![m2.to_string()]);
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: vec![m1.to_string()],
                updated_millis: now - 1_000,
            },
        )
        .unwrap();
        assert_eq!(applied, vec![m2.to_string()], "stale state dropped");
        // A future-dated state is dropped and does not poison
        // the watermark: the next honest update still applies.
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: Vec::new(),
                updated_millis: u64::MAX,
            },
        )
        .unwrap();
        assert_eq!(applied, vec![m2.to_string()], "future state dropped");
        let applied = apply_remote_pin_state(
            &store,
            &PinStateFrame {
                conversation_id: conv,
                pinned_message_ids: vec![m1.to_string()],
                updated_millis: now + 1_000,
            },
        )
        .unwrap();
        assert_eq!(applied, vec![m1.to_string()]);
        // A local unpin stamps strictly newer than the applied
        // peer state, so its broadcast wins on peers that saw
        // that state.
        unpin_message(&store, conv, m1).unwrap();
        let frame = current_pin_state(&store, conv).unwrap();
        assert!(frame.updated_millis > now + 1_000);
        assert_eq!(frame.pinned_message_ids.len(), 0);
        cleanup(&path);
    }

    #[test]
    fn pin_state_frame_round_trips_through_encrypt_decrypt() {
        use crate::envelope::{Envelope, decrypt_envelope, encrypt_envelope};
        let key = [9u8; 32];
        let conversation_id = Uuid::now_v7();
        let frame = PinStateFrame {
            conversation_id,
            pinned_message_ids: vec![Uuid::now_v7().to_string()],
            updated_millis: 3,
        };
        let envelope = Envelope::for_pin_state("alice".into(), frame.clone());
        let bytes = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &bytes).unwrap();
        assert_eq!(back.pin_state.unwrap(), frame);
    }
}
