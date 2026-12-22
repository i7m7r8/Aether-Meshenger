//! Polls (Telegram round, 2026-12-02).
//!
//! A poll travels as ratchet-encrypted frames (see `envelope.rs`),
//! exactly like an edit: poll creation ([`PollCreateFrame`]), one
//! ballot ([`PollVoteFrame`]) and closing ([`PollCloseFrame`]).
//! The sender's session encrypts each frame under the peer's
//! Double Ratchet (1:1) or under each member's 1:1 ratchet for a
//! group (fan-out, like an edit or a pin-state broadcast — see
//! `fan_out_envelope` in the app). There is no plaintext poll
//! path anywhere.
//!
//! Storage: a poll is one `MessageRecord` with kind `"poll"`
//! (its body is the question, so the message list, search index
//! and disappearing-message sweep treat it like any other
//! message) plus one [`PollRecord`](aether_store::records::PollRecord)
//! holding the options, ballots and closed flag, keyed by poll id
//! (= the poll message id).
//!
//! Rules, enforced on both sides:
//! - A poll has a non-blank question and 2..=10 distinct,
//!   non-blank options. Single-choice polls take exactly one
//!   option per ballot; multiple-choice polls take one or more.
//! - Voting again replaces the voter's previous ballot (a vote
//!   change), it never adds a second ballot.
//! - Only the poll creator may close a poll. A close from anyone
//!   else is ignored on receipt.
//! - A vote for an unknown or closed poll, or with an
//!   out-of-range option index, is ignored on receipt: the frame
//!   is dropped quietly so one bad frame cannot break the
//!   receive loop.
//! - A create for a poll the receiver already knows is a
//!   duplicate and is ignored.

use aether_store::Store;
use aether_store::records::{MessageRecord, PollRecord, PollVoteRecord};
use uuid::Uuid;

use crate::envelope::{PollCloseFrame, PollCreateFrame, PollVoteFrame};
use crate::{MessagingError, Result, now_millis};

/// Minimum number of options in a poll.
pub const MIN_POLL_OPTIONS: usize = 2;
/// Poll options have no fixed count limit; the frame-size
/// bound is the only ceiling.
/// Poll question length has no fixed limit (Jami-style);
/// kept as `usize::MAX` for API compatibility.
pub const MAX_POLL_QUESTION_CHARS: usize = usize::MAX;
/// Poll option length has no fixed limit (Jami-style);
/// kept as `usize::MAX` for API compatibility.
pub const MAX_POLL_OPTION_CHARS: usize = usize::MAX;
/// Clock-skew allowance for a remote frame's timestamp: a
/// vote dated further into the future is refused (it would
/// poison the anti-replay watermark below), and a create/
/// close stamp is clamped to now instead of poisoning
/// message ordering.
const POLL_FRAME_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

/// App-state key holding the newest applied `voted_millis`
/// for one voter on one poll: a re-delivered older ballot
/// (mailbox copy landing after a vote change) must not
/// revert the voter's current ballot.
fn vote_watermark_key(poll_id: Uuid, voter_id: &str) -> String {
    format!("poll_vote_watermark:{poll_id}:{voter_id}")
}

/// What applying a remote poll frame did. Anything but the
/// `Created` / `VoteApplied` / `Closed` variants leaves the
/// stored poll untouched, and none of them is an error: a frame
/// for an unknown poll, from a non-creator, or with an invalid
/// ballot is dropped quietly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollOutcome {
    /// A poll was created from a remote create frame.
    Created {
        /// Poll id (= the poll message id).
        poll_id: Uuid,
        /// Conversation the poll belongs to.
        conversation_id: Uuid,
    },
    /// A remote vote was applied (or replaced a previous ballot).
    VoteApplied {
        /// Poll id.
        poll_id: Uuid,
        /// Peer id of the voter.
        voter_id: String,
        /// Whether the voter already had a ballot (a vote change).
        changed: bool,
    },
    /// A poll was closed by a remote close frame from its creator.
    Closed {
        /// Poll id.
        poll_id: Uuid,
    },
    /// No such poll in the store.
    UnknownPoll {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// The poll is closed, so the vote was ignored.
    ClosedPoll {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// The frame's sender is not the poll's creator (close).
    NotCreator {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// The frame's ballot is invalid (no options, an
    /// out-of-range index, or the wrong count for the poll's
    /// choice mode).
    InvalidOption {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// The create frame is malformed (blank question, too few
    /// or too many options, duplicate or blank options).
    InvalidPoll {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// A create frame for a poll already in the store.
    AlreadyExists {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
    /// A close frame for a poll that is already closed.
    AlreadyClosed {
        /// Poll id from the frame.
        poll_id: Uuid,
    },
}

/// Validate a question and option list: trim, drop blank
/// options, and check the counts, lengths and distinctness.
/// Returns the trimmed question and options.
///
/// # Errors
///
/// Returns an error when the question is blank or too long, or
/// the options are too few, too many, blank, too long, or
/// duplicated.
fn checked_question_and_options(
    question: &str,
    options: &[String],
) -> Result<(String, Vec<String>)> {
    let question = question.trim().to_string();
    if question.is_empty() {
        return Err(MessagingError::Invalid(
            "poll question must not be empty".to_string(),
        ));
    }
    let cleaned: Vec<String> = options
        .iter()
        .map(|option| option.trim().to_string())
        .filter(|option| !option.is_empty())
        .collect();
    if cleaned.len() < MIN_POLL_OPTIONS {
        return Err(MessagingError::Invalid(format!(
            "a poll needs at least {MIN_POLL_OPTIONS} options"
        )));
    }
    let mut sorted = cleaned.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != cleaned.len() {
        return Err(MessagingError::Invalid(
            "poll options must be distinct".to_string(),
        ));
    }
    Ok((question, cleaned))
}

/// Validate a ballot against a poll: non-empty, in range,
/// distinct, and exactly one index for a single-choice poll.
///
/// # Errors
///
/// Returns an error when the ballot is empty, has an
/// out-of-range or duplicated index, or has more than one index
/// for a single-choice poll.
fn checked_ballot(poll: &PollRecord, option_indexes: &[usize]) -> Result<Vec<usize>> {
    if option_indexes.is_empty() {
        return Err(MessagingError::Invalid(
            "a vote must choose at least one option".to_string(),
        ));
    }
    if !poll.multiple_choice && option_indexes.len() != 1 {
        return Err(MessagingError::Invalid(
            "a single-choice poll takes exactly one option".to_string(),
        ));
    }
    if option_indexes
        .iter()
        .any(|index| *index >= poll.options.len())
    {
        return Err(MessagingError::Invalid(
            "vote option index is out of range".to_string(),
        ));
    }
    let mut indexes: Vec<usize> = option_indexes.to_vec();
    indexes.sort_unstable();
    indexes.dedup();
    if indexes.len() != option_indexes.len() {
        return Err(MessagingError::Invalid(
            "a vote must not repeat an option".to_string(),
        ));
    }
    Ok(indexes)
}

/// Vote counts per option, in option order. One ballot per
/// voter and one count per option per ballot, even if a
/// stored record somehow holds duplicate ballot rows or
/// repeated indexes (a forged/corrupt record must not
/// inflate the tally).
#[must_use]
pub fn tally(poll: &PollRecord) -> Vec<u64> {
    let mut counts = vec![0u64; poll.options.len()];
    let mut seen_voters = std::collections::HashSet::new();
    for vote in &poll.votes {
        if vote.peer_id.is_empty() || !seen_voters.insert(vote.peer_id.as_str()) {
            continue;
        }
        let mut seen_indexes = std::collections::HashSet::new();
        for index in &vote.option_indexes {
            if seen_indexes.insert(*index)
                && let Some(count) = counts.get_mut(*index)
            {
                *count = count.saturating_add(1);
            }
        }
    }
    counts
}

/// Number of ballots cast (one per voter). For a
/// multiple-choice poll this is smaller than the sum of
/// [`tally`]: one ballot can count for several options.
#[must_use]
pub fn total_ballots(poll: &PollRecord) -> u64 {
    let mut seen_voters = std::collections::HashSet::new();
    let ballots = poll
        .votes
        .iter()
        .filter(|vote| !vote.peer_id.is_empty() && seen_voters.insert(vote.peer_id.as_str()))
        .count();
    u64::try_from(ballots).unwrap_or(u64::MAX)
}

/// Vote share per option, in option order, as whole percents
/// of ballots cast (0 when nobody has voted yet).
#[must_use]
pub fn percentages(poll: &PollRecord) -> Vec<u64> {
    let ballots = total_ballots(poll);
    tally(poll)
        .iter()
        .map(|count| count.saturating_mul(100).checked_div(ballots).unwrap_or(0))
        .collect()
}

/// The options one voter chose, if they have voted.
#[must_use]
pub fn voter_choices<'a>(poll: &'a PollRecord, voter_id: &str) -> Option<&'a [usize]> {
    poll.votes
        .iter()
        .find(|vote| vote.peer_id == voter_id)
        .map(|vote| vote.option_indexes.as_slice())
}

/// Create a poll locally: validate, store the poll message
/// (kind `"poll"`, body = the question) and the poll record,
/// and build the [`PollCreateFrame`] the session sends to the
/// peer(s) so they store the same poll. The caller sends the
/// frame (see
/// [`MessagingSession::send_poll_create_frame_via_node`](crate::session::MessagingSession::send_poll_create_frame_via_node));
/// this function never touches the network.
///
/// # Errors
///
/// Returns an error when the question or options are invalid.
pub fn create_poll(
    store: &Store,
    creator_id: &str,
    conversation_id: Uuid,
    question: &str,
    options: &[String],
    multiple_choice: bool,
) -> Result<(MessageRecord, PollRecord, PollCreateFrame)> {
    if creator_id.is_empty() {
        return Err(MessagingError::Invalid(
            "poll creator peer id must not be empty".to_string(),
        ));
    }
    let (question, options) = checked_question_and_options(question, options)?;
    let poll_id = Uuid::now_v7();
    let created_millis = now_millis();
    let message = MessageRecord {
        id: poll_id.to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: creator_id.to_string(),
        kind: "poll".to_string(),
        body: question.clone(),
        reply_to: None,
        media_id: None,
        sent_millis: created_millis,
        status: "sent".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    };
    let poll = PollRecord {
        poll_id: poll_id.to_string(),
        conversation_id: conversation_id.to_string(),
        creator_id: creator_id.to_string(),
        question: question.clone(),
        options: options.clone(),
        multiple_choice,
        closed: false,
        closed_millis: None,
        votes: Vec::new(),
    };
    store.put_message(&message)?;
    store.put_poll(&poll)?;
    let frame = PollCreateFrame {
        poll_id,
        conversation_id,
        question,
        options,
        multiple_choice,
        created_millis,
    };
    Ok((message, poll, frame))
}

/// Apply a poll-create frame received from a peer: store the
/// poll message and poll record. A create for a poll already in
/// the store, or a malformed create, is reported in the
/// returned [`PollOutcome`] and nothing is stored.
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn apply_remote_poll_create(
    store: &Store,
    sender_id: &str,
    frame: &PollCreateFrame,
) -> Result<PollOutcome> {
    let poll_id = frame.poll_id;
    if sender_id.is_empty() {
        return Ok(PollOutcome::InvalidPoll { poll_id });
    }
    // The poll id is also a message id and the store is an
    // upsert: a create reusing an existing message's id
    // (another conversation's, or another author's) must
    // never overwrite that message and flip its authorship.
    if store.get_poll(&poll_id.to_string())?.is_some()
        || store.get_message(&poll_id.to_string())?.is_some()
    {
        return Ok(PollOutcome::AlreadyExists { poll_id });
    }
    let Ok((question, options)) = checked_question_and_options(&frame.question, &frame.options)
    else {
        return Ok(PollOutcome::InvalidPoll { poll_id });
    };
    let now = now_millis();
    let created_millis = if frame.created_millis == 0
        || frame.created_millis > now.saturating_add(POLL_FRAME_MAX_SKEW_MILLIS)
    {
        now
    } else {
        frame.created_millis
    };
    store.put_message(&MessageRecord {
        id: poll_id.to_string(),
        conversation_id: frame.conversation_id.to_string(),
        sender_id: sender_id.to_string(),
        kind: "poll".to_string(),
        body: question.clone(),
        reply_to: None,
        media_id: None,
        sent_millis: created_millis,
        status: "sent".to_string(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    })?;
    store.put_poll(&PollRecord {
        poll_id: poll_id.to_string(),
        conversation_id: frame.conversation_id.to_string(),
        creator_id: sender_id.to_string(),
        question,
        options,
        multiple_choice: frame.multiple_choice,
        closed: false,
        closed_millis: None,
        votes: Vec::new(),
    })?;
    Ok(PollOutcome::Created {
        poll_id,
        conversation_id: frame.conversation_id,
    })
}

/// Cast (or change) our vote in a poll locally: validate,
/// replace our previous ballot if any, and build the
/// [`PollVoteFrame`] the session sends to the peer(s) so they
/// record the same ballot. The caller sends the frame (see
/// [`MessagingSession::send_poll_vote_frame_via_node`](crate::session::MessagingSession::send_poll_vote_frame_via_node));
/// this function never touches the network.
///
/// # Errors
///
/// Returns an error when the poll is unknown or closed, or the
/// ballot is invalid.
pub fn cast_vote(
    store: &Store,
    voter_id: &str,
    poll_id: Uuid,
    option_indexes: &[usize],
) -> Result<(PollRecord, PollVoteFrame)> {
    if voter_id.is_empty() {
        return Err(MessagingError::Invalid(
            "voter peer id must not be empty".to_string(),
        ));
    }
    let Some(mut poll) = store.get_poll(&poll_id.to_string())? else {
        return Err(MessagingError::Invalid(format!("unknown poll {poll_id}")));
    };
    if poll.closed {
        return Err(MessagingError::Invalid(format!("poll {poll_id} is closed")));
    }
    let indexes = checked_ballot(&poll, option_indexes)?;
    let conversation_id = Uuid::parse_str(&poll.conversation_id).map_err(|_| {
        MessagingError::Invalid(format!("poll {poll_id} has a bad conversation id"))
    })?;
    // Collapse any duplicate ballot rows for this voter into
    // the one current ballot.
    poll.votes.retain(|vote| vote.peer_id != voter_id);
    poll.votes.push(PollVoteRecord {
        peer_id: voter_id.to_string(),
        option_indexes: indexes.clone(),
    });
    store.put_poll(&poll)?;
    // Strictly newer than any ballot already applied for
    // this voter, so receivers (and our own re-delivered
    // copies) order this change after them.
    let watermark = store
        .get_app_state::<u64>(&vote_watermark_key(poll_id, voter_id))?
        .unwrap_or(0);
    let voted_millis = now_millis().max(watermark.saturating_add(1));
    store.put_app_state(&vote_watermark_key(poll_id, voter_id), &voted_millis)?;
    let frame = PollVoteFrame {
        poll_id,
        conversation_id,
        option_indexes: indexes,
        voted_millis,
    };
    Ok((poll, frame))
}

/// Apply a vote frame received from a peer: record the
/// voter's ballot, replacing their previous ballot if any.
/// A vote for an unknown or closed poll, or with an invalid
/// ballot, is reported in the returned [`PollOutcome`] and the
/// poll is left alone.
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn apply_remote_vote(
    store: &Store,
    sender_id: &str,
    frame: &PollVoteFrame,
) -> Result<PollOutcome> {
    let poll_id = frame.poll_id;
    let Some(mut poll) = store.get_poll(&poll_id.to_string())? else {
        return Ok(PollOutcome::UnknownPoll { poll_id });
    };
    // The frame must act in the poll's own conversation: the
    // session gates membership on the envelope/frame
    // conversation, so a vote naming a conversation the
    // sender belongs to must not reach a poll in one they
    // were removed from (or never joined).
    if sender_id.is_empty() || frame.conversation_id.to_string() != poll.conversation_id {
        return Ok(PollOutcome::UnknownPoll { poll_id });
    }
    if poll.closed {
        return Ok(PollOutcome::ClosedPoll { poll_id });
    }
    let Ok(indexes) = checked_ballot(&poll, &frame.option_indexes) else {
        return Ok(PollOutcome::InvalidOption { poll_id });
    };
    // Anti-replay: a re-delivered older (or duplicate) ballot
    // never reverts a newer vote change, and a future-dated
    // ballot never poisons the watermark.
    if frame.voted_millis > now_millis().saturating_add(POLL_FRAME_MAX_SKEW_MILLIS) {
        return Ok(PollOutcome::InvalidOption { poll_id });
    }
    let watermark_key = vote_watermark_key(poll_id, sender_id);
    if let Some(watermark) = store.get_app_state::<u64>(&watermark_key)?
        && frame.voted_millis <= watermark
    {
        return Ok(PollOutcome::InvalidOption { poll_id });
    }
    let changed = poll.votes.iter().any(|vote| vote.peer_id == sender_id);
    poll.votes.retain(|vote| vote.peer_id != sender_id);
    poll.votes.push(PollVoteRecord {
        peer_id: sender_id.to_string(),
        option_indexes: indexes,
    });
    store.put_poll(&poll)?;
    store.put_app_state(&watermark_key, &frame.voted_millis)?;
    Ok(PollOutcome::VoteApplied {
        poll_id,
        voter_id: sender_id.to_string(),
        changed,
    })
}

/// Close one of our own polls locally: validate, mark the poll
/// closed, and build the [`PollCloseFrame`] the session sends
/// to the peer(s) so they close the same poll. The caller sends
/// the frame (see
/// [`MessagingSession::send_poll_close_frame_via_node`](crate::session::MessagingSession::send_poll_close_frame_via_node));
/// this function never touches the network.
///
/// # Errors
///
/// Returns an error when the poll is unknown, is not ours, or
/// is already closed.
pub fn close_poll(
    store: &Store,
    creator_id: &str,
    poll_id: Uuid,
) -> Result<(PollRecord, PollCloseFrame)> {
    let Some(mut poll) = store.get_poll(&poll_id.to_string())? else {
        return Err(MessagingError::Invalid(format!("unknown poll {poll_id}")));
    };
    if poll.creator_id != creator_id {
        return Err(MessagingError::Invalid(format!(
            "only the creator may close poll {poll_id}"
        )));
    }
    if poll.closed {
        return Err(MessagingError::Invalid(format!(
            "poll {poll_id} is already closed"
        )));
    }
    let conversation_id = Uuid::parse_str(&poll.conversation_id).map_err(|_| {
        MessagingError::Invalid(format!("poll {poll_id} has a bad conversation id"))
    })?;
    let closed_millis = now_millis();
    poll.closed = true;
    poll.closed_millis = Some(closed_millis);
    store.put_poll(&poll)?;
    let frame = PollCloseFrame {
        poll_id,
        conversation_id,
        closed_millis,
    };
    Ok((poll, frame))
}

/// Apply a close frame received from a peer: close the poll.
/// Only the creator's close is honoured; anything else is
/// reported in the returned [`PollOutcome`] and the poll is
/// left alone.
///
/// # Errors
///
/// Returns an error only when the store itself fails.
pub fn apply_remote_close(
    store: &Store,
    sender_id: &str,
    frame: &PollCloseFrame,
) -> Result<PollOutcome> {
    let poll_id = frame.poll_id;
    let Some(mut poll) = store.get_poll(&poll_id.to_string())? else {
        return Ok(PollOutcome::UnknownPoll { poll_id });
    };
    // Same conversation binding as votes: a creator removed
    // from the poll's conversation cannot close it through a
    // different conversation they still belong to.
    if frame.conversation_id.to_string() != poll.conversation_id {
        return Ok(PollOutcome::UnknownPoll { poll_id });
    }
    if sender_id.is_empty() || poll.creator_id != sender_id {
        return Ok(PollOutcome::NotCreator { poll_id });
    }
    if poll.closed {
        return Ok(PollOutcome::AlreadyClosed { poll_id });
    }
    poll.closed = true;
    let now = now_millis();
    poll.closed_millis = Some(
        if frame.closed_millis == 0
            || frame.closed_millis > now.saturating_add(POLL_FRAME_MAX_SKEW_MILLIS)
        {
            now
        } else {
            frame.closed_millis
        },
    );
    store.put_poll(&poll)?;
    Ok(PollOutcome::Closed { poll_id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (Arc<Store>, PathBuf) {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "aether-poll-test-{name}-{}.redb",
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

    fn options(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    fn make_poll(store: &Store) -> (Uuid, Uuid) {
        let conv = Uuid::now_v7();
        let (_message, poll, _frame) = create_poll(
            store,
            "alice",
            conv,
            "Lunch?",
            &options(&["Pizza", "Sushi", "Salad"]),
            false,
        )
        .unwrap();
        (Uuid::parse_str(&poll.poll_id).unwrap(), conv)
    }

    #[test]
    fn create_stores_poll_message_and_record() {
        let (store, path) = temp_store("create");
        let conv = Uuid::now_v7();
        let (message, poll, frame) = create_poll(
            &store,
            "alice",
            conv,
            "Lunch?",
            &options(&["Pizza", "Sushi"]),
            false,
        )
        .unwrap();
        assert_eq!(message.kind, "poll");
        assert_eq!(message.body, "Lunch?");
        assert_eq!(message.sender_id, "alice");
        assert_eq!(poll.question, "Lunch?");
        assert_eq!(poll.options, vec!["Pizza", "Sushi"]);
        assert!(!poll.closed);
        assert_eq!(poll.votes.len(), 0);
        assert_eq!(frame.poll_id.to_string(), poll.poll_id);
        assert_eq!(frame.conversation_id, conv);
        assert_eq!(frame.created_millis, message.sent_millis);
        // The stored copies agree.
        assert_eq!(
            store.get_message(&message.id).unwrap().unwrap().kind,
            "poll"
        );
        assert_eq!(store.get_poll(&poll.poll_id).unwrap().unwrap(), poll);
        cleanup(&path);
    }

    #[test]
    fn create_rejects_bad_question_and_options() {
        let (store, path) = temp_store("create-reject");
        let conv = Uuid::now_v7();
        assert!(
            create_poll(&store, "alice", conv, "   ", &options(&["A", "B"]), false)
                .unwrap_err()
                .to_string()
                .contains("must not be empty"),
            "blank question"
        );
        assert!(
            create_poll(&store, "alice", conv, "Q?", &options(&["Only one"]), false)
                .unwrap_err()
                .to_string()
                .contains("at least 2"),
            "one option"
        );
        assert!(
            create_poll(&store, "alice", conv, "Q?", &options(&["A", "A"]), false)
                .unwrap_err()
                .to_string()
                .contains("distinct"),
            "duplicate options"
        );
        // No fixed option-count limit.
        let many: Vec<String> = (0..64).map(|i| format!("opt {i}")).collect();
        assert!(
            create_poll(&store, "alice", conv, "Q?", &many, false).is_ok(),
            "many options"
        );
        // Blank options are dropped, so two blanks + one real
        // option is still too few.
        assert!(
            create_poll(
                &store,
                "alice",
                conv,
                "Q?",
                &options(&["", "  ", "A"]),
                false
            )
            .is_err(),
            "blank options dropped"
        );
        assert_eq!(
            store.list_messages().unwrap().len(),
            1,
            "only the many-option poll landed"
        );
        cleanup(&path);
    }

    #[test]
    fn vote_and_tally_counts_ballots() {
        let (store, path) = temp_store("tally");
        let (poll_id, _conv) = make_poll(&store);
        let (poll, frame) = cast_vote(&store, "bob", poll_id, &[0]).unwrap();
        assert_eq!(frame.poll_id, poll_id);
        assert_eq!(tally(&poll), vec![1, 0, 0]);
        assert_eq!(total_ballots(&poll), 1);
        assert_eq!(percentages(&poll), vec![100, 0, 0]);
        let (poll, _) = cast_vote(&store, "carol", poll_id, &[1]).unwrap();
        assert_eq!(tally(&poll), vec![1, 1, 0]);
        assert_eq!(total_ballots(&poll), 2);
        assert_eq!(percentages(&poll), vec![50, 50, 0]);
        assert_eq!(voter_choices(&poll, "bob"), Some([0].as_slice()));
        assert_eq!(voter_choices(&poll, "dave"), None);
        cleanup(&path);
    }

    #[test]
    fn vote_change_replaces_previous_ballot() {
        let (store, path) = temp_store("change");
        let (poll_id, _conv) = make_poll(&store);
        cast_vote(&store, "bob", poll_id, &[0]).unwrap();
        let (poll, _) = cast_vote(&store, "bob", poll_id, &[2]).unwrap();
        assert_eq!(tally(&poll), vec![0, 0, 1]);
        assert_eq!(total_ballots(&poll), 1, "one voter, one ballot");
        assert_eq!(voter_choices(&poll, "bob"), Some([2].as_slice()));
        cleanup(&path);
    }

    #[test]
    fn single_choice_rejects_multi_and_multiple_choice_accepts_it() {
        let (store, path) = temp_store("choice-mode");
        let (poll_id, _conv) = make_poll(&store);
        assert!(
            cast_vote(&store, "bob", poll_id, &[0, 1])
                .unwrap_err()
                .to_string()
                .contains("exactly one"),
            "two options in a single-choice poll"
        );
        assert!(
            cast_vote(&store, "bob", poll_id, &[3])
                .unwrap_err()
                .to_string()
                .contains("out of range"),
            "out-of-range index"
        );
        assert!(
            cast_vote(&store, "bob", poll_id, &[])
                .unwrap_err()
                .to_string()
                .contains("at least one"),
            "empty ballot"
        );
        // Multiple-choice poll: two indexes in one ballot.
        let conv = Uuid::now_v7();
        let (_m, poll, _f) = create_poll(
            &store,
            "alice",
            conv,
            "Toppings?",
            &options(&["Cheese", "Pepperoni", "Mushroom"]),
            true,
        )
        .unwrap();
        let multi_id = Uuid::parse_str(&poll.poll_id).unwrap();
        let (poll, _) = cast_vote(&store, "bob", multi_id, &[0, 2]).unwrap();
        assert_eq!(tally(&poll), vec![1, 0, 1]);
        assert_eq!(total_ballots(&poll), 1);
        assert_eq!(percentages(&poll), vec![100, 0, 100]);
        cleanup(&path);
    }

    #[test]
    fn remote_create_applies_and_duplicate_and_bad_create_ignored() {
        let (store, path) = temp_store("remote-create");
        let conv = Uuid::now_v7();
        let poll_id = Uuid::now_v7();
        let outcome = apply_remote_poll_create(
            &store,
            "alice",
            &PollCreateFrame {
                poll_id,
                conversation_id: conv,
                question: "Lunch?".to_string(),
                options: options(&["Pizza", "Sushi"]),
                multiple_choice: false,
                created_millis: 777,
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            PollOutcome::Created {
                poll_id,
                conversation_id: conv
            }
        );
        let stored = store.get_poll(&poll_id.to_string()).unwrap().unwrap();
        assert_eq!(stored.creator_id, "alice");
        assert_eq!(stored.question, "Lunch?");
        assert_eq!(
            store
                .get_message(&poll_id.to_string())
                .unwrap()
                .unwrap()
                .kind,
            "poll"
        );
        // Duplicate create: ignored, original untouched.
        assert_eq!(
            apply_remote_poll_create(
                &store,
                "alice",
                &PollCreateFrame {
                    poll_id,
                    conversation_id: conv,
                    question: "Changed?".to_string(),
                    options: options(&["X", "Y"]),
                    multiple_choice: false,
                    created_millis: 888,
                },
            )
            .unwrap(),
            PollOutcome::AlreadyExists { poll_id }
        );
        assert_eq!(
            store
                .get_poll(&poll_id.to_string())
                .unwrap()
                .unwrap()
                .question,
            "Lunch?"
        );
        // Malformed create (one option): ignored, nothing stored.
        let ghost = Uuid::now_v7();
        assert_eq!(
            apply_remote_poll_create(
                &store,
                "alice",
                &PollCreateFrame {
                    poll_id: ghost,
                    conversation_id: conv,
                    question: "Bad?".to_string(),
                    options: options(&["Only"]),
                    multiple_choice: false,
                    created_millis: 1,
                },
            )
            .unwrap(),
            PollOutcome::InvalidPoll { poll_id: ghost }
        );
        assert!(store.get_poll(&ghost.to_string()).unwrap().is_none());
        cleanup(&path);
    }

    #[test]
    fn remote_vote_applies_change_and_ignores_unknown_and_bad() {
        let (store, path) = temp_store("remote-vote");
        let (poll_id, conv) = make_poll(&store);
        let outcome = apply_remote_vote(
            &store,
            "bob",
            &PollVoteFrame {
                poll_id,
                conversation_id: conv,
                option_indexes: vec![1],
                voted_millis: 5,
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            PollOutcome::VoteApplied {
                poll_id,
                voter_id: "bob".to_string(),
                changed: false,
            }
        );
        // Vote change from the same voter.
        let outcome = apply_remote_vote(
            &store,
            "bob",
            &PollVoteFrame {
                poll_id,
                conversation_id: conv,
                option_indexes: vec![0],
                voted_millis: 6,
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            PollOutcome::VoteApplied {
                poll_id,
                voter_id: "bob".to_string(),
                changed: true,
            }
        );
        assert_eq!(
            tally(&store.get_poll(&poll_id.to_string()).unwrap().unwrap()),
            vec![1, 0, 0]
        );
        // Out-of-range index: ignored.
        assert_eq!(
            apply_remote_vote(
                &store,
                "carol",
                &PollVoteFrame {
                    poll_id,
                    conversation_id: conv,
                    option_indexes: vec![9],
                    voted_millis: 7,
                },
            )
            .unwrap(),
            PollOutcome::InvalidOption { poll_id }
        );
        // Unknown poll: ignored quietly.
        let ghost = Uuid::now_v7();
        assert_eq!(
            apply_remote_vote(
                &store,
                "carol",
                &PollVoteFrame {
                    poll_id: ghost,
                    conversation_id: conv,
                    option_indexes: vec![0],
                    voted_millis: 7,
                },
            )
            .unwrap(),
            PollOutcome::UnknownPoll { poll_id: ghost }
        );
        assert_eq!(
            tally(&store.get_poll(&poll_id.to_string()).unwrap().unwrap()),
            vec![1, 0, 0],
            "bad frames left the tally alone"
        );
        cleanup(&path);
    }

    #[test]
    fn close_only_by_creator_and_closed_poll_rejects_votes() {
        let (store, path) = temp_store("close");
        let (poll_id, conv) = make_poll(&store);
        // A non-creator cannot close locally.
        assert!(
            close_poll(&store, "bob", poll_id)
                .unwrap_err()
                .to_string()
                .contains("only the creator"),
            "non-creator local close"
        );
        // A non-creator's remote close is ignored.
        assert_eq!(
            apply_remote_close(
                &store,
                "bob",
                &PollCloseFrame {
                    poll_id,
                    conversation_id: conv,
                    closed_millis: 10,
                },
            )
            .unwrap(),
            PollOutcome::NotCreator { poll_id }
        );
        assert!(
            !store
                .get_poll(&poll_id.to_string())
                .unwrap()
                .unwrap()
                .closed
        );
        // The creator closes; a second close is rejected/ignored.
        let (poll, frame) = close_poll(&store, "alice", poll_id).unwrap();
        assert!(poll.closed);
        assert_eq!(frame.closed_millis, poll.closed_millis.unwrap());
        assert!(
            close_poll(&store, "alice", poll_id)
                .unwrap_err()
                .to_string()
                .contains("already closed"),
            "double local close"
        );
        assert_eq!(
            apply_remote_close(
                &store,
                "alice",
                &PollCloseFrame {
                    poll_id,
                    conversation_id: conv,
                    closed_millis: 20,
                },
            )
            .unwrap(),
            PollOutcome::AlreadyClosed { poll_id }
        );
        // Votes on the closed poll are rejected locally and
        // ignored remotely, and the tally is unchanged.
        assert!(
            cast_vote(&store, "carol", poll_id, &[0])
                .unwrap_err()
                .to_string()
                .contains("is closed"),
            "local vote on closed poll"
        );
        assert_eq!(
            apply_remote_vote(
                &store,
                "carol",
                &PollVoteFrame {
                    poll_id,
                    conversation_id: conv,
                    option_indexes: vec![0],
                    voted_millis: 30,
                },
            )
            .unwrap(),
            PollOutcome::ClosedPoll { poll_id }
        );
        assert_eq!(
            tally(&store.get_poll(&poll_id.to_string()).unwrap().unwrap()),
            vec![0, 0, 0]
        );
        // A close for an unknown poll is ignored quietly.
        let ghost = Uuid::now_v7();
        assert_eq!(
            apply_remote_close(
                &store,
                "alice",
                &PollCloseFrame {
                    poll_id: ghost,
                    conversation_id: conv,
                    closed_millis: 1,
                },
            )
            .unwrap(),
            PollOutcome::UnknownPoll { poll_id: ghost }
        );
        cleanup(&path);
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn cross_conversation_and_replayed_frames_and_id_collision_refused() {
        let (store, path) = temp_store("cross-conv");
        let (poll_id, conv) = make_poll(&store);
        let other_conv = Uuid::now_v7();
        // Vote/close naming a different conversation than the
        // poll's never apply, even from the creator.
        assert_eq!(
            apply_remote_vote(
                &store,
                "bob",
                &PollVoteFrame {
                    poll_id,
                    conversation_id: other_conv,
                    option_indexes: vec![0],
                    voted_millis: 100,
                },
            )
            .unwrap(),
            PollOutcome::UnknownPoll { poll_id }
        );
        assert_eq!(
            apply_remote_close(
                &store,
                "alice",
                &PollCloseFrame {
                    poll_id,
                    conversation_id: other_conv,
                    closed_millis: 100,
                },
            )
            .unwrap(),
            PollOutcome::UnknownPoll { poll_id }
        );
        // A newer ballot, then a re-delivered older one: the
        // stale copy must not revert the vote change.
        apply_remote_vote(
            &store,
            "bob",
            &PollVoteFrame {
                poll_id,
                conversation_id: conv,
                option_indexes: vec![1],
                voted_millis: 200,
            },
        )
        .unwrap();
        assert_eq!(
            apply_remote_vote(
                &store,
                "bob",
                &PollVoteFrame {
                    poll_id,
                    conversation_id: conv,
                    option_indexes: vec![0],
                    voted_millis: 100,
                },
            )
            .unwrap(),
            PollOutcome::InvalidOption { poll_id }
        );
        let stored = store.get_poll(&poll_id.to_string()).unwrap().unwrap();
        assert_eq!(tally(&stored), vec![0, 1, 0]);
        // A create reusing an existing message id must not
        // overwrite that message.
        let victim = Uuid::now_v7();
        store
            .put_message(&MessageRecord {
                id: victim.to_string(),
                conversation_id: other_conv.to_string(),
                sender_id: "carol".to_string(),
                kind: "text".to_string(),
                body: "original".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: 1,
                status: "sent".to_string(),
                edited_millis: None,
                forwarded_from: None,
                expires_at_millis: None,
            })
            .unwrap();
        assert_eq!(
            apply_remote_poll_create(
                &store,
                "mallory",
                &PollCreateFrame {
                    poll_id: victim,
                    conversation_id: conv,
                    question: "Hijack?".to_string(),
                    options: options(&["X", "Y"]),
                    multiple_choice: false,
                    created_millis: 300,
                },
            )
            .unwrap(),
            PollOutcome::AlreadyExists { poll_id: victim }
        );
        let message = store.get_message(&victim.to_string()).unwrap().unwrap();
        assert_eq!(message.body, "original");
        assert_eq!(message.sender_id, "carol");
        // Duplicate ballot rows / repeated indexes in a stored
        // record never inflate the tally.
        let mut forged = stored.clone();
        forged.votes.push(PollVoteRecord {
            peer_id: "bob".to_string(),
            option_indexes: vec![1, 1, 1],
        });
        assert_eq!(tally(&forged), vec![0, 1, 0]);
        assert_eq!(total_ballots(&forged), 1);
        cleanup(&path);
    }

    #[test]
    fn poll_frames_round_trip_through_encrypt_decrypt() {
        use crate::envelope::{Envelope, decrypt_envelope, encrypt_envelope};
        let key = [9u8; 32];
        let conversation_id = Uuid::now_v7();
        let poll_id = Uuid::now_v7();
        let frame = PollCreateFrame {
            poll_id,
            conversation_id,
            question: "Lunch?".to_string(),
            options: options(&["Pizza", "Sushi"]),
            multiple_choice: false,
            created_millis: 99,
        };
        let envelope = Envelope::for_poll_create("alice".into(), conversation_id, frame.clone());
        let bytes = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &bytes).unwrap();
        assert_eq!(back.poll_create.unwrap(), frame);
        let vote = PollVoteFrame {
            poll_id,
            conversation_id,
            option_indexes: vec![1],
            voted_millis: 100,
        };
        let envelope = Envelope::for_poll_vote("bob".into(), conversation_id, vote.clone());
        let back = decrypt_envelope(&key, &encrypt_envelope(&key, &envelope).unwrap()).unwrap();
        assert_eq!(back.poll_vote.unwrap(), vote);
    }
}
