//! Channels v2: all channel types on the existing private broadcast.
//!
//! Integrated in `aether-messaging` with serde + wire frames
//! ([`ChannelFrame`], `CustomFrame` kinds `channel_invite`,
//! `channel_join_request`, `channel_join_decision`,
//! `channel_leave`, `channel_view`). Existing base (already
//! DONE, do not rebuild):
//! `channels.rs` create/convert + `roles.rs` owner/admin/subscriber +
//! app `create_channel`, receiver-side `channel_can_post` enforcement,
//! `GroupKeyFrame.is_channel`. What is MISSING vs "all channel types":
//! public vs private, join-by-link/QR, subscribe/unsubscribe by the
//! subscriber (today only creator picks subscribers), join approval,
//! comments on/off, view counts, signed post attribution, channel
//! discovery record. This module adds exactly that layer.
//!
//! Serverless honesty (must stay in UI copy):
//! - "Public" = a signed DHT record (pkarr, like peer records) +
//!   anyone with the link may *request* to join; there is no server
//!   directory, no global search index; late-joiner history
//!   syncs from an admin peer (`channel_history` text pages +
//!   media DHT backfill), so it needs an admin online at some
//!   point — there is no server archive to guarantee it.
//! - No fixed subscriber limit (Jami-style): every post fans
//!   out per subscriber over 1:1 ratchets, so reach adapts to
//!   members' devices and networks instead of a hard cap.
//! - View counts are self-reported by subscribers, deduplicated
//!   per peer; they are not server-verified. Privacy: a view
//!   report (viewer identity) goes only to admins, who need it
//!   to dedupe; subscribers only ever receive the aggregate
//!   count ([`ChannelAction::ViewCount`], history extras), never
//!   who viewed. Sending is gated by the read-receipts toggle
//!   in the app layer, with the same reciprocity as seen times.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use aether_crypto::SecretString;

use crate::envelope::CustomFrame;
use crate::{MessagingError, Result};

/// Join-link prefix; the link string is what QR codes encode.
pub const CHANNEL_LINK_PREFIX: &str = "aether://channel/";
/// `CustomFrame.kind`: admin invites a peer to the channel.
pub const CHANNEL_INVITE_KIND: &str = "channel_invite";
/// `CustomFrame.kind`: peer asks to join (carries link secret).
pub const CHANNEL_JOIN_REQUEST_KIND: &str = "channel_join_request";
/// `CustomFrame.kind`: admin approves/rejects a join request.
pub const CHANNEL_JOIN_DECISION_KIND: &str = "channel_join_decision";
/// `CustomFrame.kind`: subscriber leaves.
pub const CHANNEL_LEAVE_KIND: &str = "channel_leave";
/// `CustomFrame.kind`: subscriber reports viewing a post.
/// Sent only to admins (it names the viewer, for dedupe).
pub const CHANNEL_VIEW_KIND: &str = "channel_view";
/// `CustomFrame.kind`: admin broadcasts an aggregate view
/// count. Count only — never viewer identities.
pub const CHANNEL_VIEW_COUNT_KIND: &str = "channel_view_count";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Public (link/DHT-discoverable) or private (invite-only).
pub enum ChannelVisibility {
    /// Invite-only: creator/admin adds subscribers (current behaviour).
    Private,
    /// Link/QR joinable; signed descriptor published to DHT.
    Public,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Whether link holders join at once or need approval.
pub enum JoinPolicy {
    /// Link holder joins immediately (key sent by an online admin).
    Open,
    /// Link holder requests; owner/admin approves (contact-request
    /// pattern: request -> accept is enough, no double verify).
    Approval,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
/// Channel metadata (descriptor published for public channels).
pub struct ChannelMeta {
    /// Channel id (group/conversation UUID string).
    pub channel_id: String, // group/conversation UUID string
    /// Display title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Owner peer id.
    pub owner_id: String,
    /// Public or private.
    pub visibility: ChannelVisibility,
    /// Open or approval join.
    pub join_policy: JoinPolicy,
    /// Whether subscribers may comment.
    pub comments_enabled: bool,
    /// Rotating join secret in the link; rotate to revoke old links.
    pub join_secret: SecretString,
    /// Unix millis of creation.
    pub created_millis: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Result of a join request.
pub enum JoinOutcome {
    /// Joined immediately.
    Joined,
    /// Waiting for an admin to approve.
    PendingApproval,
    /// Refused, with an honest reason for the UI.
    Rejected(&'static str),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
/// Full channel membership/view state (serialisable).
pub struct ChannelState {
    /// Metadata; `None` only for a default/empty state.
    pub meta: Option<ChannelMeta>,
    /// Admin peer ids (owner included); only admins post.
    pub admins: BTreeSet<String>,
    /// Subscriber peer ids (admins included).
    pub subscribers: BTreeSet<String>,
    /// Peers waiting for join approval.
    pub pending_join: BTreeSet<String>,
    /// Peers an admin invited: their join skips approval.
    #[serde(default)]
    pub invited: BTreeSet<String>,
    /// Banned peer ids.
    pub banned: BTreeSet<String>,
    /// `post_id` -> viewer peer ids (deduped view count).
    /// Only admins accumulate this (view reports go to admins
    /// only); it is never synced to subscribers.
    pub views: BTreeMap<String, BTreeSet<String>>,
    /// `post_id` -> aggregate count learned from an admin
    /// (live count frame or history sync). Count only, no
    /// identities. Monotonic: merges keep the maximum, so a
    /// stale/partial admin snapshot can never shrink a count.
    #[serde(default)]
    pub reported_view_counts: BTreeMap<String, u64>,
}

impl ChannelState {
    #[must_use]
    pub fn new(meta: ChannelMeta) -> Self {
        let mut s = Self {
            meta: Some(meta),
            ..Self::default()
        };
        if let Some(m) = &s.meta {
            s.admins.insert(m.owner_id.clone());
            s.subscribers.insert(m.owner_id.clone());
        }
        s
    }
    fn meta(&self) -> &ChannelMeta {
        self.meta.as_ref().expect("channel meta set")
    }
    #[must_use]
    pub fn is_admin(&self, peer: &str) -> bool {
        self.admins.contains(peer)
    }
    #[must_use]
    pub fn can_post(&self, peer: &str) -> bool {
        self.is_admin(peer) && !self.banned.contains(peer)
    }
    #[must_use]
    pub fn can_comment(&self, peer: &str) -> bool {
        self.meta.as_ref().is_some_and(|m| m.comments_enabled)
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
    }

    /// Shareable link (QR-encode this exact string, reuse `invite_qr`).
    /// Private channels still get a link, but join requires approval
    /// regardless of policy — link alone never grants the group key.
    #[must_use]
    pub fn join_link(&self) -> String {
        format!(
            "{}{}?s={}",
            CHANNEL_LINK_PREFIX,
            self.meta().channel_id,
            self.meta().join_secret.expose_secret()
        )
    }

    /// Parse `aether://channel/<id>?s=<secret>`.
    #[must_use]
    pub fn parse_join_link(link: &str) -> Option<(String, String)> {
        let rest = link.trim().strip_prefix(CHANNEL_LINK_PREFIX)?;
        let (id, query) = rest.split_once('?')?;
        let secret = query.strip_prefix("s=")?;
        if id.is_empty() || secret.is_empty() {
            return None;
        }
        Some((id.to_string(), secret.to_string()))
    }

    /// Subscriber-initiated join (the missing flow). Caller must
    /// authenticate `peer` (ratchet/DHT signature) before calling;
    /// on `Joined`, an admin distributes the group key to `peer`
    /// via the existing `distribute_group_key_best_effort` path.
    pub fn request_join(&mut self, peer: &str, presented_secret: &str) -> JoinOutcome {
        if self.banned.contains(peer) {
            return JoinOutcome::Rejected("banned from this channel");
        }
        if presented_secret != self.meta().join_secret {
            return JoinOutcome::Rejected("invalid or revoked channel link");
        }
        if self.subscribers.contains(peer) {
            return JoinOutcome::Joined;
        }
        let needs_approval = !self.invited.contains(peer)
            && (self.meta().visibility == ChannelVisibility::Private
                || self.meta().join_policy == JoinPolicy::Approval);
        if needs_approval {
            self.pending_join.insert(peer.to_string());
            JoinOutcome::PendingApproval
        } else {
            self.invited.remove(peer);
            self.subscribers.insert(peer.to_string());
            JoinOutcome::Joined
        }
    }

    /// Admin invites a peer: the invitee joins immediately on
    /// presenting the link secret, even in a private/approval
    /// channel. Returns the frame to send the invitee (it
    /// carries the join link). Invite alone grants nothing —
    /// no group key moves until they actually join.
    ///
    /// # Errors
    ///
    /// Returns an error when the caller is not an admin or the
    /// peer is banned.
    pub fn invite(&mut self, caller: &str, peer: &str) -> Result<ChannelFrame> {
        if !self.is_admin(caller) {
            return Err(MessagingError::Invalid(
                "only channel admins can invite".into(),
            ));
        }
        if self.banned.contains(peer) {
            return Err(MessagingError::Invalid(
                "peer is banned from this channel".into(),
            ));
        }
        self.invited.insert(peer.to_string());
        Ok(ChannelFrame {
            action: ChannelAction::Invite,
            channel_id: self.meta().channel_id.clone(),
            peer_id: caller.to_string(),
            join_secret: Some(self.meta().join_secret.clone()),
            post_id: None,
            view_count: None,
            approved: None,
            created_millis: crate::now_millis(),
        })
    }

    /// Admin rejects a pending join (accept is enough to join;
    /// rejection just clears the request, the peer may ask again
    /// unless banned).
    pub fn reject_join(&mut self, caller: &str, peer: &str) -> bool {
        self.is_admin(caller) && self.pending_join.remove(peer)
    }

    /// Admin bans a peer: removed from subscribers/admins/
    /// pending/invited, future joins rejected. Caller rotates
    /// the group key so the banned peer cannot read new posts.
    pub fn ban(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller) || peer == self.meta().owner_id {
            return false;
        }
        self.subscribers.remove(peer);
        self.admins.remove(peer);
        self.pending_join.remove(peer);
        self.invited.remove(peer);
        self.banned.insert(peer.to_string());
        true
    }

    /// Admin lifts a ban (peer must still join normally).
    pub fn unban(&mut self, caller: &str, peer: &str) -> bool {
        self.is_admin(caller) && self.banned.remove(peer)
    }

    /// Admin-only posting as a checked decision for senders,
    /// and the receiver-side rule for incoming channel posts:
    /// a post from a non-admin subscriber (or outsider/banned
    /// peer) must be dropped, never displayed.
    ///
    /// # Errors
    ///
    /// Returns an error naming why `peer` may not post.
    pub fn check_post(&self, peer: &str) -> Result<()> {
        if self.banned.contains(peer) {
            return Err(MessagingError::Invalid(
                "banned peers cannot post in this channel".into(),
            ));
        }
        if !self.subscribers.contains(peer) {
            return Err(MessagingError::Invalid(
                "only subscribers can post in this channel".into(),
            ));
        }
        if !self.is_admin(peer) {
            return Err(MessagingError::Invalid(
                "only channel admins can post in this channel".into(),
            ));
        }
        Ok(())
    }

    /// Whether an incoming channel post from `peer` is honoured.
    #[must_use]
    pub fn accept_remote_post(&self, peer: &str) -> bool {
        self.check_post(peer).is_ok()
    }

    /// Owner changes visibility / join policy / comments.
    /// Going private stops new link joins; existing subscribers
    /// keep reading until removed/banned.
    pub fn set_visibility(&mut self, caller: &str, visibility: ChannelVisibility) -> bool {
        if caller != self.meta().owner_id {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.visibility = visibility;
        }
        true
    }

    /// Owner toggles subscriber comments.
    pub fn set_comments_enabled(&mut self, caller: &str, enabled: bool) -> bool {
        if caller != self.meta().owner_id {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.comments_enabled = enabled;
        }
        true
    }

    /// Owner/admin approves a pending join (accept is enough).
    pub fn approve_join(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller) || !self.pending_join.contains(peer) {
            return false;
        }
        self.pending_join.remove(peer);
        self.invited.remove(peer);
        self.subscribers.insert(peer.to_string());
        true
    }

    /// Whether `peer` may leave on their own: any subscriber
    /// may, except the owner while other subscribers remain
    /// (transfer ownership first, so the channel is never
    /// left ownerless). A sole-subscriber owner may leave;
    /// the channel dissolves with them.
    #[must_use]
    pub fn can_leave(&self, peer: &str) -> bool {
        self.subscribers.contains(peer)
            && !(peer == self.meta().owner_id && self.subscribers.len() > 1)
    }

    /// Subscriber leaves on their own. The designated rotator
    /// (see [`ChannelState::leave_rotator`]) then rotates the
    /// group key so the leaver cannot read future posts.
    pub fn leave(&mut self, peer: &str) -> bool {
        if !self.can_leave(peer) {
            return false;
        }
        self.admins.remove(peer);
        self.pending_join.remove(peer);
        self.invited.remove(peer);
        self.subscribers.remove(peer)
    }

    /// Who rotates the group key after `leaver` leaves: the
    /// owner, or the lexicographically smallest remaining
    /// admin. Deterministic from the same roster on every
    /// device, so exactly one admin rotates — two rotations
    /// at the same epoch would fork the key. `None` when no
    /// admin remains (sole owner leaving).
    #[must_use]
    pub fn leave_rotator(&self, leaver: &str) -> Option<String> {
        let owner = &self.meta().owner_id;
        if owner != leaver && self.subscribers.contains(owner) {
            return Some(owner.clone());
        }
        self.admins
            .iter()
            .find(|admin| admin.as_str() != leaver && self.subscribers.contains(*admin))
            .cloned()
    }

    /// Revoke all outstanding links (admin only).
    pub fn rotate_join_secret(&mut self, caller: &str, new_secret: SecretString) -> bool {
        if !self.is_admin(caller) || new_secret.is_empty() {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.join_secret = new_secret;
        }
        true
    }

    /// Local role of `peer` in this channel, if any.
    #[must_use]
    pub fn role_of(&self, peer: &str) -> Option<ChannelRole> {
        if self.meta.as_ref().is_some_and(|m| m.owner_id == peer) {
            Some(ChannelRole::Owner)
        } else if self.admins.contains(peer) {
            Some(ChannelRole::Admin)
        } else if self.subscribers.contains(peer) {
            Some(ChannelRole::Subscriber)
        } else {
            None
        }
    }
    /// Subscriber count (admins + owner included).
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }
    /// Pending join requests awaiting an admin decision.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_join.len()
    }

    /// Owner promotes a subscriber to admin (can post/invite).
    pub fn promote_admin(&mut self, caller: &str, peer: &str) -> bool {
        caller == self.meta().owner_id
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
            && self.admins.insert(peer.to_string())
    }
    /// Owner demotes an admin back to subscriber (owner exempt).
    pub fn demote_admin(&mut self, caller: &str, peer: &str) -> bool {
        caller == self.meta().owner_id && peer != self.meta().owner_id && self.admins.remove(peer)
    }
    /// Owner transfers ownership; new owner must be a subscriber
    /// and becomes admin, old owner stays admin. Caller then
    /// re-signs the public descriptor under the new owner key.
    pub fn transfer_ownership(&mut self, caller: &str, peer: &str) -> bool {
        if caller != self.meta().owner_id
            || !self.subscribers.contains(peer)
            || self.banned.contains(peer)
        {
            return false;
        }
        self.admins.insert(peer.to_string());
        if let Some(m) = &mut self.meta {
            m.owner_id = peer.to_string();
        }
        true
    }
    /// Admin removes a subscriber (not owner, not fellow admin
    /// unless caller is owner). Caller rotates the group key.
    pub fn remove_subscriber(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller) || peer == self.meta().owner_id {
            return false;
        }
        if self.admins.contains(peer) && caller != self.meta().owner_id {
            return false;
        }
        self.admins.remove(peer);
        self.pending_join.remove(peer);
        self.invited.remove(peer);
        self.subscribers.remove(peer)
    }
    /// Owner sets join policy (open vs approval).
    pub fn set_join_policy(&mut self, caller: &str, policy: JoinPolicy) -> bool {
        if caller != self.meta().owner_id {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.join_policy = policy;
        }
        true
    }
    /// Owner edits title/description (non-empty title; the
    /// length bounds are anti-flood safety bounds for the
    /// signed descriptor, not product caps).
    pub fn set_title_description(&mut self, caller: &str, title: &str, description: &str) -> bool {
        let title = title.trim();
        if caller != self.meta().owner_id || title.is_empty() {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.title = title.to_string();
            m.description = description.trim().to_string();
        }
        true
    }

    /// Record a view report; returns the deduped view count.
    /// Only current, non-banned subscribers count. Callers
    /// must only invoke this on an admin's state: a subscriber
    /// recording views would learn who viewed what.
    pub fn record_view(&mut self, post_id: &str, viewer: &str) -> usize {
        if !self.subscribers.contains(viewer) || self.banned.contains(viewer) {
            return self.view_count(post_id);
        }
        let set = self.views.entry(post_id.to_string()).or_default();
        set.insert(viewer.to_string());
        let count = set.len();
        let reported = self
            .reported_view_counts
            .entry(post_id.to_string())
            .or_default();
        *reported = (*reported).max(count as u64);
        self.view_count(post_id)
    }
    /// Deduped view count: the larger of locally recorded
    /// viewers (admins) and the admin-reported aggregate
    /// (subscribers), so neither source can shrink the other.
    #[must_use]
    pub fn view_count(&self, post_id: &str) -> usize {
        let local = self.views.get(post_id).map_or(0, BTreeSet::len);
        let reported = self.reported_view_counts.get(post_id).copied().unwrap_or(0);
        local.max(usize::try_from(reported).unwrap_or(usize::MAX))
    }
    /// Merge an admin-reported aggregate count (monotonic).
    /// Returns true when the count grew.
    pub fn merge_reported_view_count(&mut self, post_id: &str, count: u64) -> bool {
        if count == 0 {
            return false;
        }
        let entry = self
            .reported_view_counts
            .entry(post_id.to_string())
            .or_default();
        if count > *entry {
            *entry = count;
            true
        } else {
            false
        }
    }

    /// Honest view summary: the count is deduplicated
    /// self-reported subscriber views, never server-verified.
    /// UI must label it as such (see `label`).
    #[must_use]
    pub fn view_summary(&self, post_id: &str) -> ViewSummary {
        ViewSummary {
            count: self.view_count(post_id),
            self_reported: true,
        }
    }
}

/// Role of a peer inside a channel.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelRole {
    /// Creator/current owner: posts, manages admins/settings.
    Owner,
    /// Admin: posts, invites, approves, bans.
    Admin,
    /// Subscriber: reads, comments if enabled, never posts.
    Subscriber,
}

/// A post's view count with its honesty flag.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ViewSummary {
    /// Deduplicated number of subscribers who reported viewing.
    pub count: usize,
    /// Always true: counts are subscriber self-reports.
    pub self_reported: bool,
}

impl ViewSummary {
    /// Honest UI label, e.g. "3 views (self-reported)".
    #[must_use]
    pub fn label(&self) -> String {
        format!("{} views (self-reported)", self.count)
    }
}

/// What a [`ChannelFrame`] does.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChannelAction {
    /// Admin -> invitee (carries the join secret/link).
    Invite,
    /// Joiner -> admin (carries the presented link secret).
    JoinRequest,
    /// Admin -> joiner (approved true/false).
    JoinDecision,
    /// Subscriber -> admins: I left.
    Leave,
    /// Subscriber -> admins: I viewed this post.
    View,
    /// Admin -> subscribers: aggregate count for a post.
    ViewCount,
}

impl ChannelAction {
    /// The `CustomFrame.kind` string for this action.
    #[must_use]
    pub fn kind(self) -> &'static str {
        match self {
            Self::Invite => CHANNEL_INVITE_KIND,
            Self::JoinRequest => CHANNEL_JOIN_REQUEST_KIND,
            Self::JoinDecision => CHANNEL_JOIN_DECISION_KIND,
            Self::Leave => CHANNEL_LEAVE_KIND,
            Self::View => CHANNEL_VIEW_KIND,
            Self::ViewCount => CHANNEL_VIEW_COUNT_KIND,
        }
    }
}

/// One channel wire frame (JSON payload of a [`CustomFrame`],
/// sent over the peer's 1:1 ratchet; channel posts themselves
/// keep using the group-key fan-out).
/// `Debug` is redacted: the link join secret never prints.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelFrame {
    /// Invite / join request / decision / leave / view.
    pub action: ChannelAction,
    /// Channel (group/conversation) id string.
    pub channel_id: String,
    /// Sender peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Link secret (invite + join request only).
    #[serde(default)]
    pub join_secret: Option<SecretString>,
    /// Post id (view / view-count only).
    #[serde(default)]
    pub post_id: Option<String>,
    /// Aggregate count (view-count only; never identities).
    #[serde(default)]
    pub view_count: Option<u64>,
    /// Decision (join decision only).
    #[serde(default)]
    pub approved: Option<bool>,
    /// Unix millis when created.
    /// Unix millis of creation.
    pub created_millis: u64,
}

impl std::fmt::Debug for ChannelFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelFrame")
            .field("action", &self.action)
            .field("channel_id", &self.channel_id)
            .field("join_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ChannelFrame {
    /// Build a join-request frame from a parsed join link.
    #[must_use]
    pub fn join_request(channel_id: String, peer_id: String, secret: String) -> Self {
        Self {
            action: ChannelAction::JoinRequest,
            channel_id,
            peer_id,
            join_secret: Some(SecretString::new(secret)),
            post_id: None,
            view_count: None,
            approved: None,
            created_millis: crate::now_millis(),
        }
    }

    /// Build a leave frame (subscriber -> admins).
    #[must_use]
    pub fn leave(channel_id: String, peer_id: String) -> Self {
        Self {
            action: ChannelAction::Leave,
            channel_id,
            peer_id,
            join_secret: None,
            post_id: None,
            view_count: None,
            approved: None,
            created_millis: crate::now_millis(),
        }
    }

    /// Build a view-report frame for a post.
    #[must_use]
    pub fn view(channel_id: String, peer_id: String, post_id: Uuid) -> Self {
        Self {
            action: ChannelAction::View,
            channel_id,
            peer_id,
            join_secret: None,
            post_id: Some(post_id.to_string()),
            view_count: None,
            approved: None,
            created_millis: crate::now_millis(),
        }
    }

    /// Build an aggregate view-count frame (admin ->
    /// subscribers). Carries the count only.
    #[must_use]
    pub fn view_count(channel_id: String, peer_id: String, post_id: &str, count: u64) -> Self {
        Self {
            action: ChannelAction::ViewCount,
            channel_id,
            peer_id,
            join_secret: None,
            post_id: Some(post_id.to_string()),
            view_count: Some(count),
            approved: None,
            created_millis: crate::now_millis(),
        }
    }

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

    /// Parse a [`CustomFrame`]; `Ok(None)` for non-channel kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when a channel kind carries bad JSON or
    /// the payload action disagrees with the kind.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        let expected = match frame.kind.as_str() {
            CHANNEL_INVITE_KIND => ChannelAction::Invite,
            CHANNEL_JOIN_REQUEST_KIND => ChannelAction::JoinRequest,
            CHANNEL_JOIN_DECISION_KIND => ChannelAction::JoinDecision,
            CHANNEL_LEAVE_KIND => ChannelAction::Leave,
            CHANNEL_VIEW_KIND => ChannelAction::View,
            CHANNEL_VIEW_COUNT_KIND => ChannelAction::ViewCount,
            _ => return Ok(None),
        };
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if parsed.action != expected {
            return Err(MessagingError::Invalid(
                "channel frame action does not match its kind".into(),
            ));
        }
        Ok(Some(parsed))
    }
}

impl ChannelState {
    /// Apply a channel frame from authenticated
    /// `envelope_sender`. Returns a short outcome string for
    /// logging/UI; forged senders and wrong-channel frames
    /// change nothing. Join approval still needs an admin to
    /// call [`ChannelState::approve_join`] (or the frame is
    /// auto-joined for public/open/invited peers).
    pub fn apply_remote_frame(
        &mut self,
        local_peer: &str,
        envelope_sender: &str,
        frame: &ChannelFrame,
    ) -> &'static str {
        if frame.peer_id != envelope_sender {
            return "ignored: frame peer does not match authenticated sender";
        }
        if frame.channel_id != self.meta().channel_id {
            return "ignored: wrong channel";
        }
        match frame.action {
            ChannelAction::JoinRequest => {
                match self.request_join(
                    envelope_sender,
                    frame.join_secret.as_deref().unwrap_or_default(),
                ) {
                    JoinOutcome::Joined => "joined",
                    JoinOutcome::PendingApproval => "pending approval",
                    JoinOutcome::Rejected(reason) => reason,
                }
            }
            ChannelAction::Leave => {
                if self.leave(envelope_sender) {
                    "left"
                } else {
                    "ignored: not a subscriber (or owner)"
                }
            }
            // View reports name the viewer: only an admin's
            // state may record them. A subscriber receiving
            // one (misrouted or forged fan-out) learns nothing.
            ChannelAction::View => {
                if !self.is_admin(local_peer) {
                    return "ignored: views go to admins only";
                }
                match &frame.post_id {
                    Some(post_id) => {
                        let before = self.view_count(post_id);
                        let after = self.record_view(post_id, envelope_sender);
                        if after > before {
                            "view recorded"
                        } else {
                            "view already counted"
                        }
                    }
                    None => "ignored: view without post id",
                }
            }
            // Aggregate counts: only from a current admin
            // (a subscriber inflating counts is refused),
            // monotonic merge, identities never involved.
            ChannelAction::ViewCount => {
                if !self.can_post(envelope_sender) {
                    return "ignored: view count from non-admin";
                }
                match (&frame.post_id, frame.view_count) {
                    (Some(post_id), Some(count)) => {
                        if self.merge_reported_view_count(post_id, count) {
                            "view count updated"
                        } else {
                            "view count already known"
                        }
                    }
                    _ => "ignored: view count without post id/count",
                }
            }
            // Invite/decision are consumed by the invitee/joiner
            // side, not applied to the admin's channel state.
            ChannelAction::Invite | ChannelAction::JoinDecision => {
                "noted: invite/decision for the receiving peer"
            }
        }
    }
}

/// Signed descriptor published to DHT for public channels only.
/// Sign `signing_bytes()` with the owner hybrid key (aether-crypto);
/// joiners verify against `owner_id` before trusting title/policy.
/// Private channels publish NOTHING.
#[must_use]
pub fn signing_bytes(meta: &ChannelMeta) -> Vec<u8> {
    format!(
        "aether-channel-v2|{}|{}|{}|{}|{:?}|{:?}|{}|{}",
        meta.channel_id,
        meta.owner_id,
        meta.title,
        meta.description,
        meta.visibility,
        meta.join_policy,
        meta.comments_enabled,
        meta.created_millis
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(vis: ChannelVisibility, pol: JoinPolicy) -> ChannelState {
        ChannelState::new(ChannelMeta {
            channel_id: "chan-1".into(),
            title: "News".into(),
            description: String::new(),
            owner_id: "owner".into(),
            visibility: vis,
            join_policy: pol,
            comments_enabled: true,
            join_secret: "s3cret".into(),
            created_millis: 1,
        })
    }

    #[test]
    fn public_open_join_by_link_and_leave() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        let (id, secret) = ChannelState::parse_join_link(&s.join_link()).unwrap();
        assert_eq!(id, "chan-1");
        assert_eq!(s.request_join("alice", &secret), JoinOutcome::Joined);
        assert!(!s.can_post("alice")); // subscriber reads/comments only
        assert!(s.can_comment("alice"));
        assert!(s.leave("alice"));
        assert!(!s.leave("owner"));
    }

    #[test]
    fn private_or_approval_needs_admin_accept() {
        let mut s = state(ChannelVisibility::Private, JoinPolicy::Open);
        assert_eq!(
            s.request_join("bob", "s3cret"),
            JoinOutcome::PendingApproval
        );
        assert!(!s.approve_join("bob", "bob")); // not admin
        assert!(s.approve_join("owner", "bob"));
        assert_eq!(
            s.request_join("mallory", "wrong"),
            JoinOutcome::Rejected("invalid or revoked channel link")
        );
    }

    #[test]
    fn views_dedupe_and_secret_rotation_revokes() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        s.request_join("alice", "s3cret");
        assert_eq!(s.record_view("p1", "alice"), 1);
        assert_eq!(s.record_view("p1", "alice"), 1);
        assert_eq!(s.record_view("p1", "outsider"), 1);
        assert!(s.rotate_join_secret("owner", "new".into()));
        assert!(matches!(
            s.request_join("carol", "s3cret"),
            JoinOutcome::Rejected(_)
        ));
    }

    #[test]
    fn invite_skips_approval_and_admin_only_post_enforced() {
        let mut s = state(ChannelVisibility::Private, JoinPolicy::Approval);
        // Non-admin cannot invite; admin invite lets bob join a
        // private approval channel immediately with the secret.
        assert!(s.invite("mallory", "bob").is_err());
        let frame = s.invite("owner", "bob").unwrap();
        assert_eq!(frame.action, ChannelAction::Invite);
        assert_eq!(
            s.request_join("bob", frame.join_secret.as_deref().unwrap()),
            JoinOutcome::Joined
        );
        // Admin-only post: subscriber bob cannot, owner can,
        // outsider cannot; receiver-side check agrees.
        assert!(s.check_post("owner").is_ok());
        assert!(s.check_post("bob").is_err());
        assert!(!s.accept_remote_post("bob"));
        assert!(s.accept_remote_post("owner"));
        assert!(!s.accept_remote_post("outsider"));
        // Ban removes + blocks rejoin and posting.
        assert!(s.ban("owner", "bob"));
        assert!(matches!(
            s.request_join("bob", "s3cret"),
            JoinOutcome::Rejected(_)
        ));
        assert!(s.unban("owner", "bob"));
        assert_eq!(
            s.request_join("bob", "s3cret"),
            JoinOutcome::PendingApproval
        );
        assert!(s.reject_join("owner", "bob"));
        assert!(s.pending_join.is_empty());
    }

    #[test]
    fn wire_frames_apply_and_views_are_honest() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        let join = ChannelFrame::join_request("chan-1".into(), "alice".into(), "s3cret".into());
        let custom = join.to_custom_frame().unwrap();
        assert_eq!(custom.kind, CHANNEL_JOIN_REQUEST_KIND);
        let parsed = ChannelFrame::from_custom_frame(&custom).unwrap().unwrap();
        assert_eq!(parsed, join);
        assert_eq!(s.apply_remote_frame("owner", "alice", &parsed), "joined");
        // Forged sender and wrong channel change nothing.
        assert!(
            s.apply_remote_frame("owner", "mallory", &parsed)
                .starts_with("ignored")
        );
        let wrong = ChannelFrame {
            channel_id: "other".into(),
            ..parsed.clone()
        };
        assert!(
            s.apply_remote_frame("owner", "alice", &wrong)
                .starts_with("ignored")
        );
        // Views: deduped, subscriber-only, labelled self-reported.
        let post = Uuid::now_v7();
        let view = ChannelFrame::view("chan-1".into(), "alice".into(), post);
        assert_eq!(
            s.apply_remote_frame("owner", "alice", &view),
            "view recorded"
        );
        s.apply_remote_frame("owner", "alice", &view);
        let summary = s.view_summary(&post.to_string());
        assert_eq!(summary.count, 1);
        assert!(summary.self_reported);
        assert_eq!(summary.label(), "1 views (self-reported)");
        // Leave over the wire; state persists as JSON.
        let leave = ChannelFrame {
            action: ChannelAction::Leave,
            channel_id: "chan-1".into(),
            peer_id: "alice".into(),
            join_secret: None,
            post_id: None,
            view_count: None,
            approved: None,
            created_millis: 2,
        };
        assert_eq!(s.apply_remote_frame("owner", "alice", &leave), "left");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<ChannelState>(&json).unwrap(), s);
    }
    #[test]
    fn admin_lifecycle_and_ownership_transfer() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        s.request_join("alice", "s3cret");
        s.request_join("bob", "s3cret");
        assert_eq!(s.role_of("owner"), Some(ChannelRole::Owner));
        assert_eq!(s.role_of("alice"), Some(ChannelRole::Subscriber));
        assert_eq!(s.subscriber_count(), 3);
        assert!(!s.promote_admin("alice", "bob")); // owner only
        assert!(s.promote_admin("owner", "alice"));
        assert!(s.can_post("alice"));
        assert!(!s.remove_subscriber("alice", "owner"));
        assert!(s.remove_subscriber("alice", "bob"));
        assert!(!s.demote_admin("owner", "owner"));
        assert!(s.transfer_ownership("owner", "alice"));
        assert_eq!(s.role_of("alice"), Some(ChannelRole::Owner));
        assert_eq!(s.role_of("owner"), Some(ChannelRole::Admin));
        assert!(s.set_join_policy("alice", JoinPolicy::Approval));
        assert!(s.set_title_description("alice", " News BD ", "desc"));
        assert_eq!(s.meta.as_ref().unwrap().title, "News BD");
        assert!(!s.set_title_description("alice", "  ", "x"));
    }

    #[test]
    fn view_counts_sync_without_viewer_identities() {
        let mut admin = state(ChannelVisibility::Public, JoinPolicy::Open);
        admin.request_join("alice", "s3cret");
        admin.request_join("bob", "s3cret");
        let post = Uuid::now_v7();
        for viewer in ["alice", "bob", "alice"] {
            let view = ChannelFrame::view("chan-1".into(), viewer.into(), post);
            admin.apply_remote_frame("owner", viewer, &view);
        }
        assert_eq!(admin.view_count(&post.to_string()), 2);
        // A subscriber state refuses to record who viewed.
        let mut sub = admin.clone();
        sub.views.clear();
        sub.reported_view_counts.clear();
        let view = ChannelFrame::view("chan-1".into(), "bob".into(), post);
        assert_eq!(
            sub.apply_remote_frame("alice", "bob", &view),
            "ignored: views go to admins only"
        );
        assert!(sub.views.is_empty());
        // Aggregate count from the admin merges monotonically
        // and carries no identity on the wire.
        let count = ChannelFrame::view_count("chan-1".into(), "owner".into(), &post.to_string(), 2);
        let wire = count.to_custom_frame().unwrap();
        assert_eq!(wire.kind, CHANNEL_VIEW_COUNT_KIND);
        assert!(!wire.payload_json.contains("alice"));
        assert!(!wire.payload_json.contains("bob"));
        assert_eq!(
            sub.apply_remote_frame("alice", "owner", &count),
            "view count updated"
        );
        assert_eq!(sub.view_count(&post.to_string()), 2);
        // Stale/smaller and non-admin counts never shrink it.
        let stale = ChannelFrame::view_count("chan-1".into(), "owner".into(), &post.to_string(), 1);
        assert_eq!(
            sub.apply_remote_frame("alice", "owner", &stale),
            "view count already known"
        );
        let forged = ChannelFrame::view_count("chan-1".into(), "bob".into(), &post.to_string(), 99);
        assert_eq!(
            sub.apply_remote_frame("alice", "bob", &forged),
            "ignored: view count from non-admin"
        );
        assert_eq!(sub.view_count(&post.to_string()), 2);
        // Banned viewers do not count.
        admin.ban("owner", "bob");
        assert_eq!(admin.record_view(&post.to_string(), "bob"), 2);
    }
}
