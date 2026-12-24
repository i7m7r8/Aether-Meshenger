//! Channel history sync for late joiners.
//!
//! A subscriber who joins after posts were published never
//! received them: channel posts fan out per subscriber over
//! 1:1 ratchets, and there is no server archive. Media posts
//! already backfill through the DHT mailbox
//! (`group_media_app::backfill_channel_media_for_subscriber`);
//! this module is the text-post half: a paged request/response
//! protocol over the same ratchet custom-frame channel.
//!
//! Flow: on join (approval or auto-join) an admin proactively
//! pushes history pages to the new subscriber, and a joiner
//! may also send [`HistoryRequest`] to any admin to gap-fill
//! later. Pages walk newest-first with a `(sent_millis, id)`
//! cursor; there is no total-history cap — page size is flow
//! control only, the cursor continues until `complete`.
//!
//! Trust rules (both directions, fail-closed):
//! - Only a current, non-banned subscriber may request, and
//!   only an admin may serve. A subscriber serving history
//!   could forge admin attribution, so subscribers never serve.
//! - Only admin-authored, unexpired text/reply posts travel.
//!   Media rows are excluded (bytes + row arrive via the media
//!   backfill finalize path; a row without bytes would render
//!   broken), view-once/disappearing-expired posts never replay
//!   to someone who was not the audience. Poll posts travel
//!   with a validated poll snapshot (options, ballots, closed
//!   state), reactions on synced posts travel with their page,
//!   and the admin pin list rides every batch (applied by the
//!   receiver only on the complete batch, when every pinned
//!   post is known locally). Aggregate view counts ride the
//!   page too — count only, never viewer identities (those
//!   stay on admins' devices, where dedupe happens).
//! - The receiver re-validates every post against its own
//!   channel state (admin author, channel, expiry, clock skew)
//!   and merges by message id: existing rows win unless the
//!   incoming copy carries a newer edit.

use serde::{Deserialize, Serialize};

use crate::channels_v2::ChannelState;
use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// `CustomFrame.kind`: subscriber asks an admin for history.
pub const CHANNEL_HISTORY_REQUEST_KIND: &str = "channel_history_request";
/// `CustomFrame.kind`: admin sends one page of history.
pub const CHANNEL_HISTORY_BATCH_KIND: &str = "channel_history_batch";
/// Default posts per page (flow control, not a history cap).
pub const HISTORY_PAGE_SIZE: u32 = 100;
/// Largest page a requester may ask for in one frame. The
/// cursor continues past it, so total history is unbounded.
pub const HISTORY_PAGE_MAX: u32 = 200;
/// How far a post's send time may be ahead of the receiver's
/// clock before it is refused as forged/future-dated.
pub const HISTORY_CLOCK_SKEW_MILLIS: u64 = 5 * 60 * 1_000;
/// Wire anti-flood bounds per batch frame (not product caps:
/// history itself is unbounded via the cursor; a single post
/// with more reactions/votes than this syncs the oldest
/// slice, stated honestly in the audit doc).
pub const HISTORY_REACTIONS_MAX: usize = 10_000;
/// See [`HISTORY_REACTIONS_MAX`].
pub const HISTORY_PINS_MAX: usize = 10_000;
/// Longest reaction emoji accepted from history (grapheme
/// clusters are far shorter; this is anti-flood only).
pub const HISTORY_REACTION_EMOJI_MAX_CHARS: usize = 32;
/// Largest history-batch JSON accepted from a peer, checked
/// before parsing (the per-field count bounds below only run
/// after serde has allocated the whole page). Matches the
/// transport frame bound; a serving admin shrinks a page to
/// fit (see `serve_page_with_extras`), so legitimate history
/// still walks by cursor instead of stalling on one huge page.
pub const HISTORY_BATCH_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Position in the newest-first history walk.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct HistoryCursor {
    /// Send time of the last post of the previous page.
    pub sent_millis: u64,
    /// Message id tie-break for equal send times.
    pub id: String,
}

/// One historical channel post (text/reply only; see module
/// docs for what is deliberately excluded).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryPost {
    /// Original message id (merge/dedupe key).
    pub id: String,
    /// Original author peer id; must be a channel admin.
    pub sender_id: String,
    /// `"text"`, `"reply"` or `"poll"`.
    pub kind: String,
    /// Post body.
    pub body: String,
    /// Replied-to message id, if any.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Original send time, unix millis.
    pub sent_millis: u64,
    /// Last edit time, if edited.
    #[serde(default)]
    pub edited_millis: Option<u64>,
    /// Forward-source JSON, if forwarded into the channel.
    #[serde(default)]
    pub forwarded_from: Option<String>,
    /// Disappearing expiry; expired posts never sync.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
}

impl HistoryPost {
    fn cursor(&self) -> HistoryCursor {
        HistoryCursor {
            sent_millis: self.sent_millis,
            id: self.id.clone(),
        }
    }

    /// Whether this post may travel in a history page at `now`.
    fn syncable(&self, state: &ChannelState, now_millis: u64) -> bool {
        (self.kind == "text" || self.kind == "reply" || self.kind == "poll")
            && !self.id.is_empty()
            && state.can_post(&self.sender_id)
            && self
                .expires_at_millis.is_none_or(|expiry| expiry > now_millis)
            // An edit dated before the post, or far in the
            // future, would poison merge order forever (every
            // later legitimate edit would compare older).
            && self.edited_millis.is_none_or(|edited| {
                edited >= self.sent_millis
                    && edited <= now_millis.saturating_add(HISTORY_CLOCK_SKEW_MILLIS)
            })
    }
}

/// One ballot in a [`HistoryPoll`] snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryPollVote {
    /// Voter peer id; must be a current subscriber.
    pub peer_id: String,
    /// Chosen option indexes.
    pub option_indexes: Vec<usize>,
}

/// Poll state snapshot for a synced poll post: options,
/// ballots and closed flag, so a late joiner sees results
/// and can vote in a still-open poll.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryPoll {
    /// Poll id (= poll post id).
    pub poll_id: String,
    /// Creator peer id; must equal the post author (admin).
    pub creator_id: String,
    /// Poll question (equals the post body).
    pub question: String,
    /// Option labels in display order.
    pub options: Vec<String>,
    /// Whether multiple options may be chosen.
    pub multiple_choice: bool,
    /// Whether voting is closed.
    pub closed: bool,
    /// Close time, if closed.
    #[serde(default)]
    pub closed_millis: Option<u64>,
    /// One ballot per voter.
    #[serde(default)]
    pub votes: Vec<HistoryPollVote>,
}

/// One reaction on a synced post.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryReaction {
    /// Post the reaction is on.
    pub message_id: String,
    /// Reactor peer id; must be a current subscriber.
    pub peer_id: String,
    /// Emoji.
    pub emoji: String,
    /// When the reaction was added, unix millis.
    pub created_millis: u64,
}

/// Aggregate view count for one synced post. Count only:
/// who viewed is admin-side dedupe state and never syncs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryViewCount {
    /// Post the count is for.
    pub message_id: String,
    /// Deduped self-reported viewer count.
    pub count: u64,
}

/// Subscriber -> admin: send the page before `before`
/// (`None` = newest page).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryRequest {
    /// Channel id string.
    pub channel_id: String,
    /// Requester peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Continue strictly older than this cursor.
    #[serde(default)]
    pub before: Option<HistoryCursor>,
    /// Requested page size (clamped to [`HISTORY_PAGE_MAX`]).
    #[serde(default)]
    pub page_size: u32,
}

/// Admin -> subscriber: one newest-first page.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryBatch {
    /// Channel id string.
    pub channel_id: String,
    /// Serving admin peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Posts, newest first.
    pub posts: Vec<HistoryPost>,
    /// Cursor for the next (older) page, when more remain.
    #[serde(default)]
    pub next_before: Option<HistoryCursor>,
    /// True when this page reached the oldest post.
    pub complete: bool,
    /// Poll snapshots for poll posts in this page.
    #[serde(default)]
    pub polls: Vec<HistoryPoll>,
    /// Reactions on posts in this page.
    #[serde(default)]
    pub reactions: Vec<HistoryReaction>,
    /// Admin pin list (full, pin order) on every batch;
    /// receivers apply it only on the complete batch.
    #[serde(default)]
    pub pinned_message_ids: Vec<String>,
    /// Aggregate view counts for posts in this page.
    #[serde(default)]
    pub view_counts: Vec<HistoryViewCount>,
}

/// Validated extras from a batch (see [`validate_batch_extras`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedExtras {
    /// Poll snapshots worth merging.
    pub polls: Vec<HistoryPoll>,
    /// Reactions worth merging.
    pub reactions: Vec<HistoryReaction>,
    /// Admin pin list; apply only when the batch is complete.
    pub pinned_message_ids: Vec<String>,
    /// Aggregate view counts for validated posts.
    pub view_counts: Vec<HistoryViewCount>,
}

fn valid_poll(state: &ChannelState, post: &HistoryPost, poll: &HistoryPoll) -> Option<HistoryPoll> {
    if poll.poll_id != post.id
        || poll.creator_id != post.sender_id
        || !state.can_post(&poll.creator_id)
        || poll.question.trim().is_empty()
        || poll.options.len() < 2
        || poll.options.len() > HISTORY_REACTIONS_MAX
        || poll.options.iter().any(|o| o.trim().is_empty())
    {
        return None;
    }
    let mut options = poll.options.clone();
    options.sort();
    options.dedup();
    if options.len() != poll.options.len() {
        return None;
    }
    let mut seen_voters = std::collections::BTreeSet::new();
    let mut votes = Vec::new();
    // Examine at most the retained-ballot bound: a hostile
    // snapshot with millions of invalid ballots must not make
    // validation unbounded (retained votes cap there anyway).
    for vote in poll.votes.iter().take(HISTORY_REACTIONS_MAX) {
        if vote.option_indexes.len() > poll.options.len()
            || !state.subscribers.contains(&vote.peer_id)
            || state.banned.contains(&vote.peer_id)
            || !seen_voters.insert(vote.peer_id.clone())
            || vote.option_indexes.is_empty()
            || (!poll.multiple_choice && vote.option_indexes.len() != 1)
            || vote.option_indexes.iter().any(|i| *i >= poll.options.len())
        {
            continue;
        }
        let mut idx = vote.option_indexes.clone();
        idx.sort_unstable();
        idx.dedup();
        if idx.len() != vote.option_indexes.len() {
            continue;
        }
        votes.push(HistoryPollVote {
            peer_id: vote.peer_id.clone(),
            option_indexes: idx,
        });
        if votes.len() >= HISTORY_REACTIONS_MAX {
            break;
        }
    }
    Some(HistoryPoll {
        votes,
        ..poll.clone()
    })
}

fn valid_reactions(
    state: &ChannelState,
    page_ids: &std::collections::BTreeSet<&str>,
    reactions: &[HistoryReaction],
) -> Vec<HistoryReaction> {
    let mut out: Vec<HistoryReaction> = reactions
        .iter()
        .filter(|r| {
            page_ids.contains(r.message_id.as_str())
                && state.subscribers.contains(&r.peer_id)
                && !state.banned.contains(&r.peer_id)
                && !r.emoji.is_empty()
                && r.emoji.chars().count() <= HISTORY_REACTION_EMOJI_MAX_CHARS
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        (a.created_millis, &a.message_id, &a.peer_id, &a.emoji).cmp(&(
            b.created_millis,
            &b.message_id,
            &b.peer_id,
            &b.emoji,
        ))
    });
    // Dedupe by (post, peer, emoji) keeping the oldest:
    // `dedup_by` would only catch adjacent rows, and the
    // time-first sort separates duplicates of one triple.
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|r| seen.insert((r.message_id.clone(), r.peer_id.clone(), r.emoji.clone())));
    out.truncate(HISTORY_REACTIONS_MAX);
    out
}

fn valid_view_counts(
    page_ids: &std::collections::BTreeSet<&str>,
    counts: &[HistoryViewCount],
) -> Vec<HistoryViewCount> {
    let mut by_id: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    for entry in counts {
        if page_ids.contains(entry.message_id.as_str()) && entry.count > 0 {
            let slot = by_id.entry(entry.message_id.as_str()).or_default();
            *slot = (*slot).max(entry.count);
        }
    }
    by_id
        .into_iter()
        .map(|(message_id, count)| HistoryViewCount {
            message_id: message_id.to_string(),
            count,
        })
        .collect()
}

fn valid_pins(pins: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    pins.iter()
        .filter(|id| !id.is_empty() && seen.insert((*id).clone()))
        .take(HISTORY_PINS_MAX)
        .cloned()
        .collect()
}

/// Whether `peer` may receive channel history: current
/// subscriber, not banned.
#[must_use]
pub fn may_receive_history(state: &ChannelState, peer: &str) -> bool {
    state.subscribers.contains(peer) && !state.banned.contains(peer)
}

/// Serve one page. `server` must be an admin (attribution
/// trust), `requester` a current subscriber. Returns `None`
/// when either gate fails — refusal is silent, so a probe
/// learns nothing about the channel.
///
/// `posts` is every locally stored post of the channel in any
/// order; filtering, sorting and paging happen here.
#[must_use]
pub fn serve_page(
    state: &ChannelState,
    server: &str,
    requester: &str,
    request: &HistoryRequest,
    posts: impl IntoIterator<Item = HistoryPost>,
    now_millis: u64,
) -> Option<HistoryBatch> {
    serve_page_with_extras(
        state,
        server,
        requester,
        request,
        posts,
        &[],
        &[],
        &[],
        &[],
        now_millis,
    )
}

/// [`serve_page`] plus poll snapshots, reactions and the pin
/// list. Extras are filtered to the served page and validated
/// exactly as the receiver will validate them, so a serving
/// admin never sends state the receiver must drop.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn serve_page_with_extras(
    state: &ChannelState,
    server: &str,
    requester: &str,
    request: &HistoryRequest,
    posts: impl IntoIterator<Item = HistoryPost>,
    polls: &[HistoryPoll],
    reactions: &[HistoryReaction],
    pinned_message_ids: &[String],
    view_counts: &[HistoryViewCount],
    now_millis: u64,
) -> Option<HistoryBatch> {
    let meta = state.meta.as_ref()?;
    if request.channel_id != meta.channel_id
        || request.peer_id != requester
        || !state.can_post(server)
        || !may_receive_history(state, requester)
    {
        return None;
    }
    let page_size = usize::try_from(request.page_size.clamp(1, HISTORY_PAGE_MAX))
        .unwrap_or(HISTORY_PAGE_SIZE as usize);
    let mut eligible: Vec<HistoryPost> = posts
        .into_iter()
        .filter(|post| post.syncable(state, now_millis))
        .filter(|post| {
            request
                .before
                .as_ref()
                .is_none_or(|before| post.cursor() < *before)
        })
        .collect();
    eligible.sort_by_key(|post| std::cmp::Reverse(post.cursor()));
    // Dedupe by id across the whole page, not just adjacent
    // rows: the same id at two send times is one post.
    let mut seen_ids = std::collections::BTreeSet::new();
    eligible.retain(|post| seen_ids.insert(post.id.clone()));
    let complete = eligible.len() <= page_size;
    eligible.truncate(page_size);
    let next_before = if complete {
        None
    } else {
        eligible.last().map(HistoryPost::cursor)
    };
    let page_ids: std::collections::BTreeSet<&str> =
        eligible.iter().map(|post| post.id.as_str()).collect();
    let page_polls: Vec<HistoryPoll> = eligible
        .iter()
        .filter(|post| post.kind == "poll")
        .filter_map(|post| {
            polls
                .iter()
                .find(|poll| poll.poll_id == post.id)
                .and_then(|poll| valid_poll(state, post, poll))
        })
        .collect();
    let mut batch = HistoryBatch {
        channel_id: meta.channel_id.clone(),
        peer_id: server.to_string(),
        polls: page_polls,
        reactions: valid_reactions(state, &page_ids, reactions),
        pinned_message_ids: valid_pins(pinned_message_ids),
        view_counts: valid_view_counts(&page_ids, view_counts),
        posts: eligible,
        next_before,
        complete,
    };
    shrink_batch_to(&mut batch, HISTORY_BATCH_MAX_PAYLOAD_BYTES);
    Some(batch)
}

/// Shrink a served page until its JSON fits `cap` bytes by
/// dropping the oldest posts of the page (extras follow the
/// remaining posts; the cursor then continues from the last
/// kept post, so nothing is skipped). A single post larger
/// than the cap is kept as-is: the receiver's payload bound
/// refuses it, but silently dropping the newest post would
/// corrupt the walk worse.
fn shrink_batch_to(batch: &mut HistoryBatch, cap: usize) {
    while batch.posts.len() > 1 && serde_json::to_string(&*batch).is_ok_and(|json| json.len() > cap)
    {
        batch.posts.pop();
        batch.complete = false;
        batch.next_before = batch.posts.last().map(HistoryPost::cursor);
        let kept: std::collections::BTreeSet<&str> =
            batch.posts.iter().map(|post| post.id.as_str()).collect();
        batch
            .polls
            .retain(|poll| kept.contains(poll.poll_id.as_str()));
        batch
            .reactions
            .retain(|reaction| kept.contains(reaction.message_id.as_str()));
        batch
            .view_counts
            .retain(|count| kept.contains(count.message_id.as_str()));
    }
}

/// Validate an incoming batch against local channel state and
/// return the posts worth merging, oldest first (insertion
/// order). A non-admin responder, wrong channel, or forged
/// sender yields an empty vec; individual bad posts (non-admin
/// author, expired, future-dated, wrong kind) are dropped
/// without discarding the rest of the page.
#[must_use]
pub fn validate_batch(
    state: &ChannelState,
    envelope_sender: &str,
    batch: &HistoryBatch,
    now_millis: u64,
) -> Vec<HistoryPost> {
    let Some(meta) = &state.meta else {
        return Vec::new();
    };
    if batch.channel_id != meta.channel_id
        || batch.peer_id != envelope_sender
        || !state.can_post(envelope_sender)
    {
        return Vec::new();
    }
    let mut posts: Vec<HistoryPost> = batch
        .posts
        .iter()
        .filter(|post| post.syncable(state, now_millis))
        .filter(|post| post.sent_millis <= now_millis.saturating_add(HISTORY_CLOCK_SKEW_MILLIS))
        .cloned()
        .collect();
    posts.sort_by_key(HistoryPost::cursor);
    let mut seen_ids = std::collections::BTreeSet::new();
    posts.retain(|post| seen_ids.insert(post.id.clone()));
    posts
}

/// Validate a batch's poll/reaction/pin extras against local
/// channel state and the validated posts. Same responder gate
/// as [`validate_batch`]; bad extras drop individually.
/// Pins are returned unfiltered by local knowledge — the
/// caller applies them only on a complete batch and only for
/// messages it actually holds.
#[must_use]
pub fn validate_batch_extras(
    state: &ChannelState,
    envelope_sender: &str,
    batch: &HistoryBatch,
    validated_posts: &[HistoryPost],
) -> ValidatedExtras {
    let Some(meta) = &state.meta else {
        return ValidatedExtras::default();
    };
    if batch.channel_id != meta.channel_id
        || batch.peer_id != envelope_sender
        || !state.can_post(envelope_sender)
    {
        return ValidatedExtras::default();
    }
    let page_ids: std::collections::BTreeSet<&str> = validated_posts
        .iter()
        .map(|post| post.id.as_str())
        .collect();
    ValidatedExtras {
        polls: validated_posts
            .iter()
            .filter(|post| post.kind == "poll")
            .filter_map(|post| {
                batch
                    .polls
                    .iter()
                    .find(|poll| poll.poll_id == post.id)
                    .and_then(|poll| valid_poll(state, post, poll))
            })
            .collect(),
        reactions: valid_reactions(state, &page_ids, &batch.reactions),
        pinned_message_ids: valid_pins(&batch.pinned_message_ids),
        view_counts: valid_view_counts(&page_ids, &batch.view_counts),
    }
}

/// What merging one incoming post into the local store means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeDecision {
    /// No local row: insert it.
    Insert,
    /// Local row exists but the incoming copy is a newer edit.
    UpdateEdited,
    /// Local row is current: change nothing.
    Skip,
}

/// Decide by message id + edit time. The local copy wins ties
/// so a replayed page can never rewrite settled history.
#[must_use]
pub fn merge_decision(existing: Option<&HistoryPost>, incoming: &HistoryPost) -> MergeDecision {
    match existing {
        None => MergeDecision::Insert,
        // The existing row must be the same post; a mismatched
        // id is a caller bug or a forgery, never an edit.
        Some(local) if local.id != incoming.id => MergeDecision::Skip,
        // An "edit" may change the body, never the author,
        // kind, send time or reply target: a same-id copy
        // with different attribution is a forgery, not an edit.
        Some(local)
            if incoming.sender_id == local.sender_id
                && incoming.kind == local.kind
                && incoming.sent_millis == local.sent_millis
                && incoming.reply_to == local.reply_to
                && incoming.edited_millis > local.edited_millis =>
        {
            MergeDecision::UpdateEdited
        }
        Some(_) => MergeDecision::Skip,
    }
}

impl HistoryRequest {
    /// Wrap as a [`CustomFrame`].
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: CHANNEL_HISTORY_REQUEST_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is malformed.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != CHANNEL_HISTORY_REQUEST_KIND {
            return Ok(None);
        }
        if frame.payload_json.len() > crate::channels_v2::CHANNEL_FRAME_MAX_PAYLOAD_BYTES {
            return Err(MessagingError::Invalid(
                "channel history request too large".into(),
            ));
        }
        let request: Self = serde_json::from_str(&frame.payload_json)?;
        if request.channel_id.is_empty() || request.peer_id.is_empty() {
            return Err(MessagingError::Invalid(
                "channel history request is malformed".into(),
            ));
        }
        Ok(Some(request))
    }
}

impl HistoryBatch {
    /// Wrap as a [`CustomFrame`].
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: CHANNEL_HISTORY_BATCH_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is malformed or the
    /// page exceeds the wire page bound (a hostile responder
    /// cannot make the receiver allocate unboundedly per frame;
    /// legitimate history continues via the cursor).
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != CHANNEL_HISTORY_BATCH_KIND {
            return Ok(None);
        }
        if frame.payload_json.len() > HISTORY_BATCH_MAX_PAYLOAD_BYTES {
            return Err(MessagingError::Invalid(
                "channel history page payload too large".into(),
            ));
        }
        let batch: Self = serde_json::from_str(&frame.payload_json)?;
        if batch.channel_id.is_empty()
            || batch.peer_id.is_empty()
            || batch.posts.len() > HISTORY_PAGE_MAX as usize
            || batch.polls.len() > batch.posts.len()
            || batch.reactions.len() > HISTORY_REACTIONS_MAX
            || batch.pinned_message_ids.len() > HISTORY_PINS_MAX
            || batch.view_counts.len() > batch.posts.len()
        {
            return Err(MessagingError::Invalid(
                "channel history page exceeds the page bound".into(),
            ));
        }
        Ok(Some(batch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels_v2::{ChannelMeta, ChannelVisibility, JoinPolicy};

    fn state() -> ChannelState {
        let mut s = ChannelState::new(ChannelMeta {
            channel_id: "chan-1".into(),
            title: "News".into(),
            description: String::new(),
            owner_id: "owner".into(),
            visibility: ChannelVisibility::Public,
            join_policy: JoinPolicy::Open,
            comments_enabled: true,
            join_secret: "s".into(),
            created_millis: 1,
        });
        s.subscribers.insert("alice".into());
        s.subscribers.insert("bob".into());
        s
    }

    fn post(id: &str, sender: &str, sent: u64) -> HistoryPost {
        HistoryPost {
            id: id.into(),
            sender_id: sender.into(),
            kind: "text".into(),
            body: format!("post {id}"),
            reply_to: None,
            sent_millis: sent,
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    fn request(before: Option<HistoryCursor>, page_size: u32) -> HistoryRequest {
        HistoryRequest {
            channel_id: "chan-1".into(),
            peer_id: "alice".into(),
            before,
            page_size,
        }
    }

    #[test]
    fn pages_walk_newest_first_until_complete() {
        let s = state();
        let posts: Vec<HistoryPost> = (1..=5)
            .map(|i| post(&format!("p{i}"), "owner", i * 10))
            .collect();
        let page1 = serve_page(
            &s,
            "owner",
            "alice",
            &request(None, 2),
            posts.clone(),
            1_000,
        )
        .unwrap();
        assert_eq!(
            page1
                .posts
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["p5", "p4"]
        );
        assert!(!page1.complete);
        let page2 = serve_page(
            &s,
            "owner",
            "alice",
            &request(page1.next_before.clone(), 2),
            posts.clone(),
            1_000,
        )
        .unwrap();
        assert_eq!(
            page2
                .posts
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>(),
            ["p3", "p2"]
        );
        let page3 = serve_page(
            &s,
            "owner",
            "alice",
            &request(page2.next_before.clone(), 2),
            posts,
            1_000,
        )
        .unwrap();
        assert_eq!(page3.posts.len(), 1);
        assert!(page3.complete);
        assert!(page3.next_before.is_none());
    }

    #[test]
    fn only_admin_serves_and_only_subscriber_receives() {
        let s = state();
        let posts = vec![post("p1", "owner", 10)];
        // Subscriber cannot serve (attribution forgery).
        assert!(serve_page(&s, "bob", "alice", &request(None, 10), posts.clone(), 100).is_none());
        // Outsider cannot receive.
        let mut outsider = request(None, 10);
        outsider.peer_id = "mallory".into();
        assert!(serve_page(&s, "owner", "mallory", &outsider, posts.clone(), 100).is_none());
        // Banned subscriber cannot receive.
        let mut banned = state();
        banned.ban("owner", "alice");
        assert!(serve_page(&banned, "owner", "alice", &request(None, 10), posts, 100).is_none());
    }

    #[test]
    fn non_admin_expired_and_media_posts_never_sync() {
        let s = state();
        let mut expired = post("p2", "owner", 20);
        expired.expires_at_millis = Some(50);
        let mut media = post("p3", "owner", 30);
        media.kind = "image".into();
        let posts = vec![
            post("p1", "owner", 10),
            post("px", "bob", 40),
            expired,
            media,
        ];
        let page = serve_page(&s, "owner", "alice", &request(None, 10), posts, 100).unwrap();
        assert_eq!(page.posts.len(), 1);
        assert_eq!(page.posts[0].id, "p1");
        assert!(page.complete);
    }

    #[test]
    fn validate_batch_rejects_forged_responder_and_bad_posts() {
        let s = state();
        let batch = HistoryBatch {
            channel_id: "chan-1".into(),
            peer_id: "owner".into(),
            posts: vec![
                post("p2", "owner", 20),
                post("px", "bob", 30),        // non-admin author
                post("pf", "owner", 999_999), // future-dated
                post("p1", "owner", 10),
            ],
            next_before: None,
            complete: true,
            polls: Vec::new(),
            reactions: Vec::new(),
            pinned_message_ids: Vec::new(),
            view_counts: Vec::new(),
        };
        // Envelope sender must be the claimed admin responder.
        assert_eq!(
            validate_batch(&s, "bob", &batch, 100),
            [] as [HistoryPost; 0]
        );
        let ok = validate_batch(&s, "owner", &batch, 100);
        assert_eq!(
            ok.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["p1", "p2"]
        );
    }

    #[test]
    fn merge_decision_insert_update_skip() {
        let incoming = post("p1", "owner", 10);
        assert_eq!(merge_decision(None, &incoming), MergeDecision::Insert);
        assert_eq!(
            merge_decision(Some(&incoming), &incoming),
            MergeDecision::Skip
        );
        let mut edited = incoming.clone();
        edited.edited_millis = Some(50);
        edited.body = "edited".into();
        assert_eq!(
            merge_decision(Some(&incoming), &edited),
            MergeDecision::UpdateEdited
        );
        assert_eq!(
            merge_decision(Some(&edited), &incoming),
            MergeDecision::Skip
        );
    }

    #[test]
    fn wire_frames_round_trip_and_page_bound_enforced() {
        let req = request(None, 50);
        let parsed = HistoryRequest::from_custom_frame(&req.to_custom_frame().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parsed, req);
        let batch = HistoryBatch {
            channel_id: "chan-1".into(),
            peer_id: "owner".into(),
            posts: vec![post("p1", "owner", 10)],
            next_before: None,
            complete: true,
            polls: Vec::new(),
            reactions: Vec::new(),
            pinned_message_ids: Vec::new(),
            view_counts: Vec::new(),
        };
        let parsed = HistoryBatch::from_custom_frame(&batch.to_custom_frame().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parsed, batch);
        let mut huge = batch;
        huge.posts = (0..=HISTORY_PAGE_MAX)
            .map(|i| post(&format!("p{i}"), "owner", u64::from(i)))
            .collect();
        assert!(HistoryBatch::from_custom_frame(&huge.to_custom_frame().unwrap()).is_err());
    }

    #[test]
    fn duplicate_ids_and_poisoned_edits_never_sync_or_merge() {
        let s = state();
        let mut future_edit = post("p3", "owner", 30);
        future_edit.edited_millis = Some(u64::MAX);
        let batch = HistoryBatch {
            channel_id: "chan-1".into(),
            peer_id: "owner".into(),
            // Same id at non-adjacent send times + poisoned edit.
            posts: vec![
                post("p1", "owner", 10),
                post("p2", "owner", 20),
                post("p1", "owner", 40),
                future_edit,
            ],
            next_before: None,
            complete: true,
            polls: Vec::new(),
            reactions: Vec::new(),
            pinned_message_ids: Vec::new(),
            view_counts: Vec::new(),
        };
        let ok = validate_batch(&s, "owner", &batch, 100);
        assert_eq!(
            ok.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            ["p1", "p2"]
        );
        // Same-id "edit" changing the author is a forgery.
        let local = post("p1", "owner", 10);
        let mut forged = post("p1", "bob", 10);
        forged.edited_millis = Some(50);
        assert_eq!(merge_decision(Some(&local), &forged), MergeDecision::Skip);
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn poll_reaction_pin_extras_sync_and_validate() {
        let s = state();
        let mut poll_post = post("poll1", "owner", 20);
        poll_post.kind = "poll".into();
        poll_post.body = "Lunch?".into();
        let poll = HistoryPoll {
            poll_id: "poll1".into(),
            creator_id: "owner".into(),
            question: "Lunch?".into(),
            options: vec!["Yes".into(), "No".into()],
            multiple_choice: false,
            closed: false,
            closed_millis: None,
            votes: vec![
                HistoryPollVote {
                    peer_id: "alice".into(),
                    option_indexes: vec![0],
                },
                // Outsider ballot and invalid index drop.
                HistoryPollVote {
                    peer_id: "mallory".into(),
                    option_indexes: vec![1],
                },
                HistoryPollVote {
                    peer_id: "bob".into(),
                    option_indexes: vec![9],
                },
            ],
        };
        let reactions = vec![
            HistoryReaction {
                message_id: "poll1".into(),
                peer_id: "alice".into(),
                emoji: "🔥".into(),
                created_millis: 25,
            },
            HistoryReaction {
                message_id: "poll1".into(),
                peer_id: "mallory".into(),
                emoji: "🔥".into(),
                created_millis: 26,
            },
            HistoryReaction {
                message_id: "ghost".into(),
                peer_id: "alice".into(),
                emoji: "🔥".into(),
                created_millis: 27,
            },
        ];
        let batch = serve_page_with_extras(
            &s,
            "owner",
            "alice",
            &request(None, 10),
            vec![post("p1", "owner", 10), poll_post],
            &[poll],
            &reactions,
            &["poll1".into(), "poll1".into(), "p1".into()],
            &[
                HistoryViewCount {
                    message_id: "poll1".into(),
                    count: 7,
                },
                // Ghost post count drops; zero drops.
                HistoryViewCount {
                    message_id: "ghost".into(),
                    count: 3,
                },
                HistoryViewCount {
                    message_id: "p1".into(),
                    count: 0,
                },
            ],
            100,
        )
        .unwrap();
        assert_eq!(batch.posts.len(), 2);
        assert_eq!(batch.polls.len(), 1);
        assert_eq!(batch.polls[0].votes.len(), 1);
        assert_eq!(batch.reactions.len(), 1);
        assert_eq!(batch.pinned_message_ids, ["poll1", "p1"]);
        assert_eq!(
            batch.view_counts,
            [HistoryViewCount {
                message_id: "poll1".into(),
                count: 7
            }]
        );
        // Receiver validation agrees; forged responder gets nothing.
        let posts = validate_batch(&s, "owner", &batch, 100);
        let extras = validate_batch_extras(&s, "owner", &batch, &posts);
        assert_eq!(extras.polls.len(), 1);
        assert_eq!(extras.reactions.len(), 1);
        assert_eq!(extras.view_counts.len(), 1);
        assert_eq!(extras.view_counts[0].count, 7);
        assert_eq!(
            validate_batch_extras(&s, "bob", &batch, &posts),
            ValidatedExtras::default()
        );
        // Wire round-trip, and old batches without extras parse.
        let parsed = HistoryBatch::from_custom_frame(&batch.to_custom_frame().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parsed, batch);
        let old = r#"{"channel_id":"chan-1","peer_id":"owner","posts":[],"complete":true}"#;
        let frame = CustomFrame {
            kind: CHANNEL_HISTORY_BATCH_KIND.into(),
            payload_json: old.into(),
        };
        assert_eq!(
            HistoryBatch::from_custom_frame(&frame)
                .unwrap()
                .unwrap()
                .polls,
            [] as [HistoryPoll; 0]
        );
    }

    #[test]
    fn oversized_batch_payload_rejected_before_parse_and_page_shrinks_to_fit() {
        let frame = CustomFrame {
            kind: CHANNEL_HISTORY_BATCH_KIND.into(),
            payload_json: "x".repeat(HISTORY_BATCH_MAX_PAYLOAD_BYTES + 1),
        };
        assert!(HistoryBatch::from_custom_frame(&frame).is_err());
        // A served page over the byte cap drops its oldest
        // posts (extras follow), stays incomplete, and the
        // cursor continues from the last kept post.
        let s = state();
        let posts: Vec<HistoryPost> = (1..=4)
            .map(|i| {
                let mut p = post(&format!("p{i}"), "owner", i * 10);
                p.body = "y".repeat(400);
                p
            })
            .collect();
        let mut batch = serve_page(&s, "owner", "alice", &request(None, 10), posts, 1_000).unwrap();
        assert!(batch.complete && batch.posts.len() == 4);
        shrink_batch_to(&mut batch, 1_000);
        assert!(serde_json::to_string(&batch).unwrap().len() <= 1_000);
        assert!(!batch.complete);
        assert_eq!(batch.posts[0].id, "p4");
        assert_eq!(
            batch.next_before.as_ref().unwrap().id,
            batch.posts.last().unwrap().id
        );
    }

    #[test]
    fn duplicate_reactions_and_mismatched_merge_id_never_apply() {
        let s = state();
        let reaction = |peer: &str, at: u64| HistoryReaction {
            message_id: "p1".into(),
            peer_id: peer.into(),
            emoji: "🔥".into(),
            created_millis: at,
        };
        // Alice's duplicate is separated by Bob's reaction in
        // time order; it must still dedupe to one.
        let batch = serve_page_with_extras(
            &s,
            "owner",
            "alice",
            &request(None, 10),
            vec![post("p1", "owner", 10)],
            &[],
            &[
                reaction("alice", 11),
                reaction("bob", 12),
                reaction("alice", 13),
            ],
            &[],
            &[],
            100,
        )
        .unwrap();
        assert_eq!(batch.reactions.len(), 2);
        // An "edit" for a different post id is never an update.
        let local = post("p1", "owner", 10);
        let mut other = post("p2", "owner", 10);
        other.edited_millis = Some(50);
        assert_eq!(merge_decision(Some(&local), &other), MergeDecision::Skip);
    }
}
