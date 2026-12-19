//! Channel history sync wiring (core: `channel_history`).
//!
//! Late joiners get text history two ways, both over the 1:1
//! ratchet custom-frame channel:
//! - proactive: on approval/auto-join the admin pushes every
//!   page to the new subscriber ([`push_history_to_subscriber`],
//!   called beside the media DHT backfill);
//! - pull: a joiner who learns of approval (or opens a channel
//!   with a gap) sends a request to an admin
//!   ([`request_history`]) and follows the cursor until the
//!   batch says `complete`.
//!
//! Merged posts land as `read` rows — history must not bump
//! unread counts or fire notifications for old posts. Poll
//! snapshots, reactions and (on the complete batch) the pin
//! list merge alongside their posts, as do aggregate view
//! counts (count only — viewer identities never leave the
//! admins' devices). Media
//! posts are not in these pages; their bytes and rows arrive
//! through the group-media DHT backfill finalize path.

use std::sync::Arc;

use aether_messaging::channel_history::{
    HISTORY_PAGE_SIZE, HistoryBatch, HistoryCursor, HistoryPoll, HistoryPollVote, HistoryPost,
    HistoryReaction, HistoryRequest, HistoryViewCount, MergeDecision, ValidatedExtras,
    merge_decision, serve_page_with_extras, validate_batch, validate_batch_extras,
};
use aether_messaging::envelope::{CustomFrame, Envelope};
use aether_store::MessageRecord;
use aether_store::records::{PollRecord, PollVoteRecord, ReactionRecord};
use slint::Weak;
use tracing::info;
use uuid::Uuid;

use crate::{AppState, AppWindow, channel_app, is_blocked, now_millis, send_envelope_to_peer};

fn record_to_post(record: &MessageRecord) -> HistoryPost {
    HistoryPost {
        id: record.id.clone(),
        sender_id: record.sender_id.clone(),
        kind: record.kind.clone(),
        body: record.body.clone(),
        reply_to: record.reply_to.clone(),
        sent_millis: record.sent_millis,
        edited_millis: record.edited_millis,
        forwarded_from: record.forwarded_from.clone(),
        expires_at_millis: record.expires_at_millis,
    }
}

fn post_to_record(channel_id: &str, post: &HistoryPost) -> MessageRecord {
    MessageRecord {
        id: post.id.clone(),
        conversation_id: channel_id.to_string(),
        sender_id: post.sender_id.clone(),
        kind: post.kind.clone(),
        body: post.body.clone(),
        reply_to: post.reply_to.clone(),
        media_id: None,
        sent_millis: post.sent_millis,
        // History is already-read by definition: no unread
        // bump, no notification for posts from before joining.
        status: "read".to_string(),
        edited_millis: post.edited_millis,
        forwarded_from: post.forwarded_from.clone(),
        expires_at_millis: post.expires_at_millis,
    }
}

fn send_custom(state: &AppState, channel_id: Uuid, peer: &str, custom: CustomFrame) {
    let envelope = Envelope::for_custom(state.local_peer_id.clone(), channel_id, custom);
    send_envelope_to_peer(state, peer, &envelope);
}

/// Serve one page to `requester` if the core gates allow it.
/// Outer `None` = refused/nothing sent; inner cursor `Some`
/// = more pages remain.
#[expect(clippy::option_option)] // outer None = refused, inner = cursor (see doc)
fn serve_one_page(
    state: &AppState,
    channel_id: Uuid,
    requester: &str,
    before: Option<HistoryCursor>,
) -> Option<Option<HistoryCursor>> {
    let channel = channel_app::state_for(&state.store, &channel_id.to_string())?;
    let request = HistoryRequest {
        channel_id: channel_id.to_string(),
        peer_id: requester.to_string(),
        before,
        page_size: HISTORY_PAGE_SIZE,
    };
    let messages = state
        .store
        .list_messages_for(&channel_id.to_string())
        .ok()?;
    let polls: Vec<HistoryPoll> = messages
        .iter()
        .filter(|record| record.kind == "poll")
        .filter_map(|record| state.store.get_poll(&record.id).ok().flatten())
        .map(|poll| HistoryPoll {
            poll_id: poll.poll_id.clone(),
            creator_id: poll.creator_id.clone(),
            question: poll.question.clone(),
            options: poll.options.clone(),
            multiple_choice: poll.multiple_choice,
            closed: poll.closed,
            closed_millis: poll.closed_millis,
            votes: poll
                .votes
                .iter()
                .map(|vote| HistoryPollVote {
                    peer_id: vote.peer_id.clone(),
                    option_indexes: vote.option_indexes.clone(),
                })
                .collect(),
        })
        .collect();
    let reactions: Vec<HistoryReaction> = messages
        .iter()
        .flat_map(|record| {
            state
                .store
                .get_reactions_for(&record.id)
                .unwrap_or_default()
        })
        .map(|reaction| HistoryReaction {
            message_id: reaction.message_id,
            peer_id: reaction.peer_id,
            emoji: reaction.emoji,
            created_millis: reaction.created_millis,
        })
        .collect();
    let pinned = state
        .store
        .get_conversation(&channel_id.to_string())
        .ok()
        .flatten()
        .map(|record| record.pinned_message_ids)
        .unwrap_or_default();
    // Aggregate counts only: the viewer sets behind them
    // stay on this (admin) device.
    let view_counts: Vec<HistoryViewCount> = messages
        .iter()
        .filter_map(|record| {
            let count = channel.view_count(&record.id);
            (count > 0).then(|| HistoryViewCount {
                message_id: record.id.clone(),
                count: count as u64,
            })
        })
        .collect();
    let batch = serve_page_with_extras(
        &channel,
        &state.local_peer_id,
        requester,
        &request,
        messages.iter().map(record_to_post),
        &polls,
        &reactions,
        &pinned,
        &view_counts,
        now_millis(),
    )?;
    let next = batch.next_before.clone();
    if let Ok(custom) = batch.to_custom_frame() {
        send_custom(state, channel_id, requester, custom);
    }
    Some(next)
}

/// Proactive late-joiner push: every history page to the new
/// subscriber, newest first, until complete. No page-count
/// cap — the whole channel history syncs. Returns pages sent.
/// Silent no-op when we are not an admin or the peer is not a
/// current subscriber (core gates decide).
pub(crate) fn push_history_to_subscriber(
    state: &AppState,
    channel_id: Uuid,
    subscriber: &str,
) -> usize {
    if subscriber == state.local_peer_id || is_blocked(state, subscriber) {
        return 0;
    }
    let mut before = None;
    let mut pages = 0usize;
    loop {
        match serve_one_page(state, channel_id, subscriber, before) {
            Some(Some(cursor)) => {
                pages += 1;
                before = Some(cursor);
            }
            Some(None) => {
                pages += 1;
                break;
            }
            None => break,
        }
    }
    if pages > 0 {
        info!(
            "channel history: {pages} page(s) pushed to late joiner {subscriber} in {channel_id}"
        );
    }
    pages
}

/// Ask an admin for history (joiner side). The response pages
/// chain automatically in [`handle_frame`] until complete.
pub(crate) fn request_history(state: &AppState, channel_id: Uuid, admin: &str) {
    request_history_page(state, channel_id, admin, None);
}

fn request_history_page(
    state: &AppState,
    channel_id: Uuid,
    admin: &str,
    before: Option<HistoryCursor>,
) {
    let request = HistoryRequest {
        channel_id: channel_id.to_string(),
        peer_id: state.local_peer_id.clone(),
        before,
        page_size: HISTORY_PAGE_SIZE,
    };
    if let Ok(custom) = request.to_custom_frame() {
        send_custom(state, channel_id, admin, custom);
    }
}

/// Merge validated posts into the store. Returns rows changed.
fn merge_posts(state: &AppState, channel_id: &str, posts: &[HistoryPost]) -> usize {
    let mut changed = 0usize;
    for post in posts {
        let existing = state
            .store
            .get_message(&post.id)
            .ok()
            .flatten()
            .map(|record| record_to_post(&record));
        match merge_decision(existing.as_ref(), post) {
            MergeDecision::Insert => {
                if state
                    .store
                    .put_message(&post_to_record(channel_id, post))
                    .is_ok()
                {
                    changed += 1;
                }
            }
            MergeDecision::UpdateEdited => {
                if let Ok(Some(mut record)) = state.store.get_message(&post.id) {
                    record.body.clone_from(&post.body);
                    record.edited_millis = post.edited_millis;
                    if state.store.put_message(&record).is_ok() {
                        changed += 1;
                    }
                }
            }
            MergeDecision::Skip => {}
        }
    }
    changed
}

/// Merge validated poll/reaction/pin extras. Poll ballots
/// union by voter (admin snapshot wins per voter, local-only
/// ballots — e.g. our own vote the admin had not seen — are
/// kept); closed is sticky. Reactions are idempotent rows.
/// Pins replace the local list only on a complete batch and
/// only for messages actually held in this channel, so a
/// partial page can never unpin settled posts.
fn merge_extras(
    state: &AppState,
    channel_id: &str,
    extras: &ValidatedExtras,
    complete: bool,
) -> usize {
    let mut changed = 0usize;
    for poll in &extras.polls {
        let existing = state.store.get_poll(&poll.poll_id).ok().flatten();
        let mut votes: Vec<PollVoteRecord> = poll
            .votes
            .iter()
            .map(|vote| PollVoteRecord {
                peer_id: vote.peer_id.clone(),
                option_indexes: vote.option_indexes.clone(),
            })
            .collect();
        let mut closed = poll.closed;
        let mut closed_millis = poll.closed_millis;
        if let Some(local) = &existing {
            for vote in &local.votes {
                if !votes.iter().any(|kept| kept.peer_id == vote.peer_id) {
                    votes.push(vote.clone());
                }
            }
            closed |= local.closed;
            closed_millis = closed_millis.max(local.closed_millis);
        }
        let record = PollRecord {
            poll_id: poll.poll_id.clone(),
            conversation_id: channel_id.to_string(),
            creator_id: poll.creator_id.clone(),
            question: poll.question.clone(),
            options: poll.options.clone(),
            multiple_choice: poll.multiple_choice,
            closed,
            closed_millis,
            votes,
        };
        if existing.as_ref() != Some(&record) && state.store.put_poll(&record).is_ok() {
            changed += 1;
        }
    }
    for reaction in &extras.reactions {
        let record = ReactionRecord {
            message_id: reaction.message_id.clone(),
            peer_id: reaction.peer_id.clone(),
            emoji: reaction.emoji.clone(),
            created_millis: reaction.created_millis,
        };
        if state.store.put_reaction(&record).is_ok() {
            changed += 1;
        }
    }
    if !extras.view_counts.is_empty() {
        let grew = channel_app::update(&state.store, channel_id, |channel| {
            let mut any = false;
            for entry in &extras.view_counts {
                any |= channel.merge_reported_view_count(&entry.message_id, entry.count);
            }
            any
        });
        if grew {
            changed += 1;
        }
    }
    if complete && let Ok(Some(mut conversation)) = state.store.get_conversation(channel_id) {
        let held: Vec<String> = extras
            .pinned_message_ids
            .iter()
            .filter(|id| {
                state
                    .store
                    .get_message(id)
                    .ok()
                    .flatten()
                    .is_some_and(|message| message.conversation_id == channel_id)
            })
            .cloned()
            .collect();
        if conversation.pinned_message_ids != held {
            conversation.pinned_message_ids = held;
            if state.store.put_conversation(&conversation).is_ok() {
                changed += 1;
            }
        }
    }
    changed
}

/// Handle an inbound history request/batch frame. Returns
/// true when the frame was a history frame (handled or
/// honestly refused), false for other kinds.
pub(crate) fn handle_frame(
    state: &Arc<AppState>,
    weak: &Weak<AppWindow>,
    peer: &str,
    custom: &CustomFrame,
) -> bool {
    if let Ok(Some(request)) = HistoryRequest::from_custom_frame(custom) {
        // Admin side: serve the requested page only. The
        // requester follows the cursor for older pages, so a
        // single request never floods.
        if let Ok(channel_id) = Uuid::parse_str(&request.channel_id)
            && !is_blocked(state, peer)
        {
            let state_for_work = state.clone();
            let peer_owned = peer.to_string();
            std::thread::spawn(move || {
                serve_one_page(
                    &state_for_work,
                    channel_id,
                    &peer_owned,
                    request.before.clone(),
                );
            });
        }
        return true;
    }
    if let Ok(Some(batch)) = HistoryBatch::from_custom_frame(custom) {
        // Joiner side: validate against our own channel state
        // (responder must be an admin we know), merge, then
        // chain the next page request until complete.
        let Ok(channel_id) = Uuid::parse_str(&batch.channel_id) else {
            return true;
        };
        let Some(channel) = channel_app::state_for(&state.store, &batch.channel_id) else {
            return true;
        };
        let posts = validate_batch(&channel, peer, &batch, now_millis());
        let extras = validate_batch_extras(&channel, peer, &batch, &posts);
        let changed = merge_posts(state, &batch.channel_id, &posts)
            + merge_extras(state, &batch.channel_id, &extras, batch.complete);
        if changed > 0 {
            info!(
                "channel history: {changed} post(s) merged in {} from {peer}",
                batch.channel_id
            );
            crate::refresh_messages_full_from_event_loop(state, weak);
        }
        if !batch.complete
            && let Some(cursor) = batch.next_before.clone()
        {
            let state_for_work = state.clone();
            let peer_owned = peer.to_string();
            std::thread::spawn(move || {
                request_history_page(&state_for_work, channel_id, &peer_owned, Some(cursor));
            });
        }
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_rows_land_read_without_media() {
        let post = HistoryPost {
            id: "p1".into(),
            sender_id: "owner".into(),
            kind: "text".into(),
            body: "hello".into(),
            reply_to: None,
            sent_millis: 10,
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        };
        let record = post_to_record("chan-1", &post);
        assert_eq!(record.status, "read");
        assert!(record.media_id.is_none());
        assert_eq!(record.conversation_id, "chan-1");
        assert_eq!(record_to_post(&record), post);
    }
}
