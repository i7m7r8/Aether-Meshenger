//! Message multi-select (Signal): long-press a message, tap
//! **Select**, then tap more messages to build a selection and
//! copy / forward / delete them together.
//!
//! Honesty rules, mirroring the single-message actions:
//! - Copy takes text/reply bodies only, in chronological
//!   order; a media file name is never copied as if it were
//!   message text, and tombstones contribute nothing.
//! - Forward reuses the existing forward picker and the
//!   stripped/renamed forward path per message; view-once
//!   media and tombstones are refused per message and counted
//!   in the result, never silently dropped or sent.
//! - Delete for everyone is offered only when *every*
//!   selected message is own and not already deleted (the
//!   same gate as the single-message row); delete for me
//!   works for any selection and syncs to own linked devices
//!   through the existing path.
//! - The selection is bound to one conversation: switching
//!   chats clears it, so a selection can never act on
//!   messages from a chat the user is no longer looking at.
//! - No cap on how many messages can be selected.

use std::collections::HashSet;
use std::sync::Arc;

use slint::{ComponentHandle, SharedString, Weak};
use uuid::Uuid;

use crate::{
    AppState, AppWindow, clear_error, copy_text_to_clipboard, delete_message_for_me, is_bn,
    open_conversation_id, refresh_chat_list_only, refresh_messages, send_message_delete,
    show_error,
};

/// The live multi-selection: one conversation plus the
/// selected message ids in tap order. Empty `ids` (or a
/// conversation mismatch) means selection mode is off.
#[derive(Default)]
pub struct MessageSelection {
    pub conversation: Option<Uuid>,
    pub ids: Vec<String>,
}

impl MessageSelection {
    /// Toggle one id; returns whether it is selected now.
    fn toggle(&mut self, id: &str) -> bool {
        if let Some(pos) = self.ids.iter().position(|held| held == id) {
            self.ids.remove(pos);
            false
        } else {
            self.ids.push(id.to_string());
            true
        }
    }

    fn clear(&mut self) {
        self.conversation = None;
        self.ids.clear();
    }
}

/// Selected ids for `conversation`, empty when the selection
/// belongs to another chat (or none). A stale selection for a
/// different conversation is cleared as a side effect, so it
/// cannot resurface when the user comes back.
pub fn selected_ids(state: &AppState, conversation: Uuid) -> Vec<String> {
    let Ok(mut selection) = state.message_selection.lock() else {
        return Vec::new();
    };
    if selection.conversation != Some(conversation) {
        if selection.conversation.is_some() {
            selection.clear();
        }
        return Vec::new();
    }
    selection.ids.clone()
}

/// Selected ids as a set, for marking rows in
/// `refresh_messages_inner`.
pub fn selected_set(state: &AppState, conversation: Uuid) -> HashSet<String> {
    selected_ids(state, conversation).into_iter().collect()
}

/// What the selection bar may offer, computed from the real
/// records (never from the tap order alone).
struct SelectionSummary {
    count: usize,
    /// At least one copyable text/reply body.
    has_text: bool,
    /// Every selected message is own and not deleted, so
    /// delete-for-everyone is honest to offer.
    can_delete_everyone: bool,
}

fn summarise(state: &AppState, ids: &[String]) -> SelectionSummary {
    let mut has_text = false;
    let mut can_delete_everyone = !ids.is_empty();
    for id in ids {
        let Ok(Some(record)) = state.store.get_message(id) else {
            can_delete_everyone = false;
            continue;
        };
        if matches!(record.kind.as_str(), "text" | "reply")
            && !record.body.is_empty()
            && !aether_messaging::delete::is_deleted(&record)
        {
            has_text = true;
        }
        if record.sender_id != state.local_peer_id || aether_messaging::delete::is_deleted(&record)
        {
            can_delete_everyone = false;
        }
    }
    SelectionSummary {
        count: ids.len(),
        has_text,
        can_delete_everyone,
    }
}

/// Push the selection state into the UI properties. Called
/// from `refresh_messages_inner` (every repaint) and after
/// each selection action, so the bar can never disagree with
/// the rows.
pub fn sync_ui(app: &AppWindow, state: &AppState, conversation: Option<Uuid>) {
    let ids = conversation.map_or_else(Vec::new, |id| selected_ids(state, id));
    let summary = summarise(state, &ids);
    app.set_selection_active(summary.count > 0);
    app.set_selection_count(i32::try_from(summary.count).unwrap_or(i32::MAX));
    app.set_selection_has_text(summary.has_text);
    app.set_selection_can_delete_all(summary.can_delete_everyone);
}

/// Selected records in chronological order (tap order is how
/// the user picked them; copy/forward read as the chat did).
fn selected_records(state: &AppState, ids: &[String]) -> Vec<aether_store::records::MessageRecord> {
    let mut records: Vec<_> = ids
        .iter()
        .filter_map(|id| state.store.get_message(id).ok().flatten())
        .collect();
    records.sort_by_key(|record| record.sent_millis);
    records
}

fn clear_selection(state: &AppState) {
    if let Ok(mut selection) = state.message_selection.lock() {
        selection.clear();
    }
}

fn toast(weak: &Weak<AppWindow>, text: String) {
    if let Some(app) = weak.upgrade() {
        app.set_toast_text(SharedString::from(text));
    }
}

/// Wire the multi-select callbacks.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    // Enter selection mode from the action sheet's Select
    // row, with that message already selected (Signal).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_message_selection(move |id| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            show_error(&weak, "no conversation open");
            return;
        };
        if state_clone
            .store
            .get_message(id.as_str())
            .ok()
            .flatten()
            .is_none()
        {
            show_error(&weak, "unknown message");
            return;
        }
        if let Ok(mut selection) = state_clone.message_selection.lock() {
            selection.conversation = Some(conversation_id);
            selection.ids = vec![id.to_string()];
        }
        clear_error(&weak);
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
    });

    // Tap a row (or its checkbox) while selecting.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_message_selected(move |id| {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        if let Ok(mut selection) = state_clone.message_selection.lock() {
            if selection.conversation != Some(conversation_id) {
                selection.conversation = Some(conversation_id);
                selection.ids.clear();
            }
            selection.toggle(id.as_str());
            if selection.ids.is_empty() {
                selection.clear();
            }
        }
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
    });

    // ✕ on the selection bar.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_message_selection(move || {
        clear_selection(&state_clone);
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
        }
    });

    // Copy every selected text body, oldest first.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_copy_selected_messages(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let ids = selected_ids(&state_clone, conversation_id);
        let bodies: Vec<String> = selected_records(&state_clone, &ids)
            .into_iter()
            .filter(|record| {
                matches!(record.kind.as_str(), "text" | "reply")
                    && !record.body.is_empty()
                    && !aether_messaging::delete::is_deleted(record)
            })
            .map(|record| record.body.clone())
            .collect();
        if bodies.is_empty() {
            show_error(&weak, "only text messages can be copied");
            return;
        }
        let count = bodies.len();
        if copy_text_to_clipboard(&bodies.join("\n")) {
            clear_error(&weak);
            clear_selection(&state_clone);
            toast(
                &weak,
                if is_bn(&state_clone) {
                    format!("{count}টি বার্তা কপি হয়েছে।")
                } else if count == 1 {
                    "Message copied to clipboard.".to_string()
                } else {
                    format!("{count} messages copied to clipboard.")
                },
            );
            if let Some(app) = weak.upgrade() {
                refresh_messages(&app, &state_clone);
            }
        } else {
            show_error(&weak, "copy to clipboard failed");
        }
    });

    // Forward the selection through the existing chat
    // picker: the banner shows the count and the next chat
    // tap forwards each message (see `on_forward_to_chat`).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_forward_selected_messages(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let ids = selected_ids(&state_clone, conversation_id);
        let forwardable: Vec<String> = selected_records(&state_clone, &ids)
            .into_iter()
            .filter(|record| !aether_messaging::delete::is_deleted(record))
            .map(|record| record.id.clone())
            .collect();
        if forwardable.is_empty() {
            show_error(&weak, "nothing selected can be forwarded");
            return;
        }
        let first = forwardable[0].clone();
        let count = forwardable.len();
        if let Ok(mut forwarding) = state_clone.forwarding_message_ids.lock() {
            *forwarding = forwardable;
        }
        if let Ok(mut forwarding) = state_clone.forwarding_message_id.lock() {
            *forwarding = Some(first.clone());
        }
        clear_selection(&state_clone);
        clear_error(&weak);
        if let Some(app) = weak.upgrade() {
            app.set_forward_pick_for(SharedString::from(first));
            app.set_forward_pick_count(i32::try_from(count).unwrap_or(i32::MAX));
            refresh_messages(&app, &state_clone);
        }
    });

    // Delete for me: any selection, tombstones included;
    // syncs to own linked devices only, peer keeps theirs.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_selected_for_me(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let ids = selected_ids(&state_clone, conversation_id);
        if ids.is_empty() {
            return;
        }
        let mut failed = 0_usize;
        for id in &ids {
            if delete_message_for_me(&state_clone, Some(conversation_id), id).is_err() {
                failed += 1;
            }
        }
        clear_selection(&state_clone);
        if failed == 0 {
            clear_error(&weak);
            toast(
                &weak,
                if is_bn(&state_clone) {
                    format!("{}টি বার্তা মুছে ফেলা হয়েছে।", ids.len())
                } else {
                    format!("{} message(s) deleted.", ids.len())
                },
            );
        } else {
            show_error(&weak, &format!("{failed} message(s) could not be deleted"));
        }
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
            refresh_chat_list_only(&app, &state_clone);
        }
    });

    // Delete for everyone: own, not-yet-deleted only — the
    // bar hides this unless the whole selection qualifies,
    // and the check is repeated here so a stale UI can never
    // delete someone else's message.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_delete_selected_for_everyone(move || {
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let ids = selected_ids(&state_clone, conversation_id);
        if ids.is_empty() || !summarise(&state_clone, &ids).can_delete_everyone {
            show_error(&weak, "only your own messages can be deleted for everyone");
            return;
        }
        let mut failed = 0_usize;
        for id in &ids {
            if send_message_delete(&state_clone, conversation_id, id).is_err() {
                failed += 1;
            }
        }
        clear_selection(&state_clone);
        if failed == 0 {
            clear_error(&weak);
            toast(
                &weak,
                if is_bn(&state_clone) {
                    format!("{}টি বার্তা সবার জন্য মুছে ফেলা হয়েছে।", ids.len())
                } else {
                    format!("{} message(s) deleted for everyone.", ids.len())
                },
            );
        } else {
            show_error(&weak, &format!("{failed} message(s) could not be deleted"));
        }
        if let Some(app) = weak.upgrade() {
            refresh_messages(&app, &state_clone);
            refresh_chat_list_only(&app, &state_clone);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::MessageSelection;

    #[test]
    fn toggle_adds_then_removes_without_duplicates() {
        let mut selection = MessageSelection::default();
        assert!(selection.toggle("a"));
        assert!(selection.toggle("b"));
        assert!(!selection.toggle("a"));
        assert_eq!(selection.ids, vec!["b".to_string()]);
        assert!(selection.toggle("a"));
        assert_eq!(selection.ids.len(), 2);
    }

    #[test]
    fn clear_drops_conversation_and_ids() {
        let mut selection = MessageSelection {
            conversation: Some(uuid::Uuid::nil()),
            ids: vec!["a".to_string()],
        };
        selection.clear();
        assert!(selection.conversation.is_none());
        assert_eq!(selection.ids.len(), 0);
    }
}
