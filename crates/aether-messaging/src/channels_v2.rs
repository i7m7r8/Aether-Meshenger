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
//! - "Public" = a hybrid-signed descriptor published as a
//!   chunked BEP 44 record under slots derived from the channel
//!   id (`crate::channel_dht`) + anyone with the link may
//!   *request* to join; there is no server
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

use aether_crypto::kem::HybridKemPublicKey;
use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_crypto::{Identity, PublicIdentity, SecretString};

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
/// Largest channel-frame JSON accepted from a peer. A channel
/// frame carries ids and at most one secret, never post
/// bodies, so this is an anti-flood bound, not a product cap.
pub const CHANNEL_FRAME_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// How far a channel frame's creation time may be ahead of
/// the receiver's clock before it is refused as future-dated.
pub const CHANNEL_FRAME_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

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
    /// Joined immediately (newly added subscriber).
    Joined,
    /// Already a subscriber: nothing changed. Distinct from
    /// [`JoinOutcome::Joined`] so callers do not re-distribute
    /// the group key / re-push history on every replayed or
    /// repeated join request from an existing subscriber.
    AlreadyJoined,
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
    fn owner_id(&self) -> Option<&str> {
        self.meta.as_ref().map(|meta| meta.owner_id.as_str())
    }
    /// Whether `peer` is the owner *and* a current, non-banned
    /// subscriber. A crafted/legacy state naming a removed or
    /// banned owner must not keep handing them owner powers,
    /// and a default state (`meta == None`, e.g. deserialised
    /// peer/store input) must fail closed, never panic.
    #[must_use]
    pub fn is_owner(&self, peer: &str) -> bool {
        !peer.is_empty()
            && self.owner_id() == Some(peer)
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
    }
    #[must_use]
    pub fn is_admin(&self, peer: &str) -> bool {
        // Admin powers require current, non-banned
        // subscription: a banned or removed peer left in the
        // admin set by a crafted roster could otherwise still
        // invite, approve, ban and rotate the join secret.
        !peer.is_empty()
            && self.admins.contains(peer)
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
    }
    #[must_use]
    pub fn can_post(&self, peer: &str) -> bool {
        self.is_admin(peer) && !self.banned.contains(peer)
    }
    #[must_use]
    pub fn can_comment(&self, peer: &str) -> bool {
        !peer.is_empty()
            && self.meta.as_ref().is_some_and(|m| m.comments_enabled)
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
    }

    /// Commenting as a checked decision for senders, and the
    /// receiver-side rule for incoming channel comments: a
    /// comment is a reply to an admin post from a current,
    /// non-banned subscriber while comments are on. Anything
    /// else from a non-admin is a post, and posts stay
    /// admin-only ([`ChannelState::check_post`]).
    ///
    /// # Errors
    ///
    /// Returns an error naming why `peer` may not comment.
    pub fn check_comment(&self, peer: &str) -> Result<()> {
        if self.banned.contains(peer) {
            return Err(MessagingError::Invalid(
                "banned peers cannot comment in this channel".into(),
            ));
        }
        if !self.subscribers.contains(peer) {
            return Err(MessagingError::Invalid(
                "only subscribers can comment in this channel".into(),
            ));
        }
        if !self.meta.as_ref().is_some_and(|m| m.comments_enabled) {
            return Err(MessagingError::Invalid(
                "comments are off in this channel".into(),
            ));
        }
        Ok(())
    }

    /// Whether an incoming channel comment from `peer` is
    /// honoured (the caller also checks it replies to a known
    /// post in this channel).
    #[must_use]
    pub fn accept_remote_comment(&self, peer: &str) -> bool {
        self.check_comment(peer).is_ok()
    }

    /// Shareable link (QR-encode this exact string, reuse `invite_qr`).
    /// Private channels still get a link, but join requires approval
    /// regardless of policy — link alone never grants the group key.
    #[must_use]
    pub fn join_link(&self) -> String {
        let Some(meta) = &self.meta else {
            return String::new();
        };
        format!(
            "{}{}?s={}",
            CHANNEL_LINK_PREFIX,
            meta.channel_id,
            meta.join_secret.expose_secret()
        )
    }

    /// Parse `aether://channel/<id>?s=<secret>`.
    #[must_use]
    pub fn parse_join_link(link: &str) -> Option<(String, String)> {
        let rest = link.trim().strip_prefix(CHANNEL_LINK_PREFIX)?;
        let (id, query) = rest.split_once('?')?;
        let secret = query.strip_prefix("s=")?;
        // Delimiters/control/whitespace would make the link
        // ambiguous (extra query params, fragments, smuggled
        // path segments); real ids/secrets never contain them.
        let clean = |value: &str| {
            !value.is_empty()
                && !value
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || "/?#&".contains(c))
        };
        if !clean(id) || !clean(secret) {
            return None;
        }
        Some((id.to_string(), secret.to_string()))
    }

    /// Subscriber-initiated join (the missing flow). Caller must
    /// authenticate `peer` (ratchet/DHT signature) before calling;
    /// on `Joined`, an admin distributes the group key to `peer`
    /// via the existing `distribute_group_key_best_effort` path.
    pub fn request_join(&mut self, peer: &str, presented_secret: &str) -> JoinOutcome {
        let Some(meta) = &self.meta else {
            return JoinOutcome::Rejected("unknown channel");
        };
        // An empty stored secret is no secret: presenting ""
        // must never match it and join. Secret is checked
        // before ban status so a link-less probe learns
        // nothing about who is banned.
        if peer.is_empty() || meta.join_secret.is_empty() || presented_secret != meta.join_secret {
            return JoinOutcome::Rejected("invalid or revoked channel link");
        }
        if self.banned.contains(peer) {
            return JoinOutcome::Rejected("banned from this channel");
        }
        if self.subscribers.contains(peer) {
            // Clear stale invite/pending markers so they cannot
            // skip approval on a later rejoin after leaving.
            self.invited.remove(peer);
            self.pending_join.remove(peer);
            return JoinOutcome::AlreadyJoined;
        }
        if !self.admins.iter().any(|admin| self.is_admin(admin)) {
            // Dissolved/ownerless with no admin to distribute
            // the key or moderate: joining would resurrect a
            // channel nobody can run.
            return JoinOutcome::Rejected("channel has no admin");
        }
        let needs_approval = !self.invited.contains(peer)
            && (meta.visibility == ChannelVisibility::Private
                || meta.join_policy == JoinPolicy::Approval);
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
        if peer.is_empty() || self.banned.contains(peer) {
            return Err(MessagingError::Invalid(
                "peer is banned from this channel".into(),
            ));
        }
        if self.subscribers.contains(peer) {
            // Already in: handing them the join secret would
            // let a plain subscriber invite others past
            // approval.
            return Err(MessagingError::Invalid(
                "peer is already a subscriber".into(),
            ));
        }
        let Some(meta) = &self.meta else {
            return Err(MessagingError::Invalid("unknown channel".into()));
        };
        let frame = ChannelFrame {
            action: ChannelAction::Invite,
            channel_id: meta.channel_id.clone(),
            peer_id: caller.to_string(),
            join_secret: Some(meta.join_secret.clone()),
            post_id: None,
            view_count: None,
            approved: None,
            created_millis: crate::now_millis(),
        };
        self.invited.insert(peer.to_string());
        Ok(frame)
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
        if !self.is_admin(caller) || peer.is_empty() || self.is_owner(peer) {
            return false;
        }
        // Fellow admins are owner-only to ban, exactly as for
        // removal; otherwise any admin could purge the rest.
        if self.admins.contains(peer) && !self.is_owner(caller) {
            return false;
        }
        let changed = self.subscribers.remove(peer)
            | self.admins.remove(peer)
            | self.pending_join.remove(peer)
            | self.invited.remove(peer)
            | self.banned.insert(peer.to_string());
        // `false` on a replayed ban so the caller does not
        // rotate the group key (and fork the epoch) again.
        changed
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
        if !self.is_owner(caller) {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.visibility = visibility;
        }
        true
    }

    /// Owner toggles subscriber comments.
    pub fn set_comments_enabled(&mut self, caller: &str, enabled: bool) -> bool {
        if !self.is_owner(caller) {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.comments_enabled = enabled;
        }
        true
    }

    /// Owner/admin approves a pending join (accept is enough).
    pub fn approve_join(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller)
            || peer.is_empty()
            || self.banned.contains(peer)
            || !self.pending_join.contains(peer)
        {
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
        self.meta.is_some()
            && self.subscribers.contains(peer)
            && !(self.is_owner(peer) && self.subscribers.len() > 1)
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
        if let Some(owner) = self.owner_id()
            && owner != leaver
            && self.is_owner(owner)
        {
            return Some(owner.to_string());
        }
        self.admins
            .iter()
            .find(|admin| admin.as_str() != leaver && self.is_admin(admin))
            .cloned()
    }

    /// Revoke all outstanding links (admin only).
    pub fn rotate_join_secret(&mut self, caller: &str, new_secret: SecretString) -> bool {
        if !self.is_admin(caller)
            || new_secret.is_empty()
            || self
                .meta
                .as_ref()
                .is_some_and(|meta| meta.join_secret == new_secret)
        {
            // Rotating to the same secret revokes nothing;
            // report failure instead of false assurance.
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
        if self.is_owner(peer) {
            Some(ChannelRole::Owner)
        } else if self.is_admin(peer) {
            Some(ChannelRole::Admin)
        } else if !peer.is_empty() && self.subscribers.contains(peer) && !self.banned.contains(peer)
        {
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
        self.is_owner(caller)
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
            && self.admins.insert(peer.to_string())
    }
    /// Owner demotes an admin back to subscriber (owner exempt).
    pub fn demote_admin(&mut self, caller: &str, peer: &str) -> bool {
        self.is_owner(caller) && !self.is_owner(peer) && self.admins.remove(peer)
    }
    /// Owner transfers ownership; new owner must be a subscriber
    /// and becomes admin, old owner stays admin. Caller then
    /// re-signs the public descriptor under the new owner key.
    pub fn transfer_ownership(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_owner(caller)
            || peer.is_empty()
            || !self.subscribers.contains(peer)
            || self.banned.contains(peer)
        {
            return false;
        }
        // Old owner stays admin even if a legacy/crafted
        // state never listed them in the admin set.
        self.admins.insert(caller.to_string());
        self.admins.insert(peer.to_string());
        if let Some(m) = &mut self.meta {
            m.owner_id = peer.to_string();
        }
        true
    }
    /// Admin removes a subscriber (not owner, not fellow admin
    /// unless caller is owner). Caller rotates the group key.
    pub fn remove_subscriber(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller) || peer.is_empty() || self.is_owner(peer) {
            return false;
        }
        if self.admins.contains(peer) && !self.is_owner(caller) {
            return false;
        }
        // True when any roster set changed (a ghost admin /
        // pending / invited entry included), so the caller
        // rotates the group key; false on a replayed removal.
        self.admins.remove(peer)
            | self.pending_join.remove(peer)
            | self.invited.remove(peer)
            | self.subscribers.remove(peer)
    }
    /// Owner sets join policy (open vs approval).
    pub fn set_join_policy(&mut self, caller: &str, policy: JoinPolicy) -> bool {
        if !self.is_owner(caller) {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.join_policy = policy;
        }
        true
    }
    /// Owner edits title/description (non-empty title).
    pub fn set_title_description(&mut self, caller: &str, title: &str, description: &str) -> bool {
        let title = title.trim();
        if !self.is_owner(caller) || title.is_empty() {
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
        if post_id.is_empty()
            || viewer.is_empty()
            || !self.subscribers.contains(viewer)
            || self.banned.contains(viewer)
        {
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
    /// Returns true when the count grew. The count is clipped
    /// to the current subscriber count: views are deduplicated
    /// per subscriber, so a larger report is forged or poisoned
    /// and must not pin the count at an absurd value forever
    /// (merges never shrink). A stale local roster can clip a
    /// legitimate count, but a later report after the roster
    /// catches up grows it again.
    pub fn merge_reported_view_count(&mut self, post_id: &str, count: u64) -> bool {
        let count = count.min(self.subscribers.len() as u64);
        if post_id.is_empty() || count == 0 {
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
        if frame.payload_json.len() > CHANNEL_FRAME_MAX_PAYLOAD_BYTES {
            return Err(MessagingError::Invalid(
                "channel frame payload too large".into(),
            ));
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if parsed.action != expected {
            return Err(MessagingError::Invalid(
                "channel frame action does not match its kind".into(),
            ));
        }
        // Per-action shape: fields belonging to another action
        // (a leave carrying a join secret, a view carrying an
        // approval, ...) are smuggling/confusion, never legit.
        let has_secret = parsed
            .join_secret
            .as_ref()
            .is_some_and(|secret| !secret.is_empty());
        // Post ids are message UUIDs (see the `view` builder);
        // anything else is a forged key for the view maps,
        // whose entries persist per distinct post id.
        let has_post = parsed
            .post_id
            .as_ref()
            .is_some_and(|post_id| Uuid::parse_str(post_id).is_ok());
        let well_formed = !parsed.channel_id.is_empty()
            && !parsed.peer_id.is_empty()
            && match parsed.action {
                ChannelAction::Invite | ChannelAction::JoinRequest => {
                    has_secret
                        && parsed.post_id.is_none()
                        && parsed.view_count.is_none()
                        && parsed.approved.is_none()
                }
                ChannelAction::JoinDecision => {
                    parsed.approved.is_some()
                        && parsed.join_secret.is_none()
                        && parsed.post_id.is_none()
                        && parsed.view_count.is_none()
                }
                ChannelAction::Leave => {
                    parsed.join_secret.is_none()
                        && parsed.post_id.is_none()
                        && parsed.view_count.is_none()
                        && parsed.approved.is_none()
                }
                ChannelAction::View => {
                    has_post
                        && parsed.join_secret.is_none()
                        && parsed.view_count.is_none()
                        && parsed.approved.is_none()
                }
                ChannelAction::ViewCount => {
                    has_post
                        && parsed.view_count.is_some()
                        && parsed.join_secret.is_none()
                        && parsed.approved.is_none()
                }
            };
        if !well_formed {
            return Err(MessagingError::Invalid(
                "channel frame is malformed for its action".into(),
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
        let Some(meta) = &self.meta else {
            return "ignored: unknown channel";
        };
        if frame.channel_id != meta.channel_id {
            return "ignored: wrong channel";
        }
        if frame.created_millis > crate::now_millis().saturating_add(CHANNEL_FRAME_MAX_SKEW_MILLIS)
        {
            return "ignored: frame is future-dated";
        }
        match frame.action {
            // Join requests go to admins only: a plain
            // subscriber applying one would add the joiner to
            // their roster and (in the app) hand out the group
            // key and history, bypassing admin approval/bans
            // their local state may not know about.
            ChannelAction::JoinRequest => {
                if !self.is_admin(local_peer) {
                    return "ignored: join requests go to admins only";
                }
                match self.request_join(
                    envelope_sender,
                    frame.join_secret.as_deref().unwrap_or_default(),
                ) {
                    JoinOutcome::Joined => "joined",
                    JoinOutcome::AlreadyJoined => "already subscribed",
                    JoinOutcome::PendingApproval => "pending approval",
                    JoinOutcome::Rejected(reason) => reason,
                }
            }
            // Leave frames likewise go to admins (key rotation
            // is theirs); applying one on a subscriber only
            // desyncs that subscriber's roster.
            ChannelAction::Leave => {
                if !self.is_admin(local_peer) {
                    return "ignored: leave frames go to admins only";
                }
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

/// Canonical bytes a [`SignedChannelDescriptor`] owner signature
/// covers (plus the owner identity keys, bound in by the
/// descriptor itself). Private channels publish NOTHING.
#[must_use]
pub fn signing_bytes(meta: &ChannelMeta) -> Vec<u8> {
    // Length-prefixed fields: a plain `|` join is ambiguous
    // when a title/description/id itself contains `|`, which
    // would let one signed descriptor be re-read as another.
    let mut out = b"aether-channel-v3".to_vec();
    let mut field = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    field(meta.channel_id.as_bytes());
    field(meta.owner_id.as_bytes());
    field(meta.title.as_bytes());
    field(meta.description.as_bytes());
    field(format!("{:?}", meta.visibility).as_bytes());
    field(format!("{:?}", meta.join_policy).as_bytes());
    field(&[u8::from(meta.comments_enabled)]);
    field(&meta.created_millis.to_be_bytes());
    out
}

/// Wire version of a [`SignedChannelDescriptor`]. Version 2
/// adds the signed publish/expiry stamps: the DHT slot seed is
/// publicly derivable from the channel id, so without signed
/// freshness a squatter could replay a stale descriptor (old
/// title, comments since turned off, channel since made
/// private) under a fresh chunk manifest forever. Version 1
/// was never published, so it is not accepted on decode.
pub const CHANNEL_DESCRIPTOR_VERSION: u8 = 2;
/// Descriptor lifetime cap; the owner republishes while online
/// (see `crate::channel_dht`), and fetch also tries the
/// previous epoch. Going private cannot recall copies already
/// on the DHT — they stop verifying at expiry, at most this
/// long after the last publish.
pub const CHANNEL_DESCRIPTOR_TTL_MILLIS: u64 = 2 * 24 * 60 * 60 * 1000;
const CHANNEL_DESCRIPTOR_MAGIC: &[u8; 6] = b"AECH01";
/// Serialised hybrid verifying key length (Ed25519 + ML-DSA-65).
const DESCRIPTOR_SIGNING_PUBLIC_LEN: usize = 1_984;
/// Serialised hybrid KEM public key length (X25519 + ML-KEM-768).
const DESCRIPTOR_KEM_PUBLIC_LEN: usize = 1_216;
/// Serialised hybrid signature length (Ed25519 + ML-DSA-65).
const DESCRIPTOR_SIGNATURE_LEN: usize = 3_373;
/// Per-string-field cap on decode: a descriptor is peer-supplied
/// DHT data, so a hostile record must not make the verifier
/// allocate/hash unbounded title/description bytes. This is a
/// record-shape bound, not a product cap on channel text.
const DESCRIPTOR_MAX_FIELD_BYTES: usize = 64 * 1024;

fn descriptor_signing_bytes(
    meta: &ChannelMeta,
    owner: &PublicIdentity,
    published_millis: u64,
    expires_millis: u64,
) -> Vec<u8> {
    // signing_bytes() covers the meta; bind the owner identity
    // keys and the publish/expiry stamps in too, so a
    // descriptor cannot be re-pointed at a different owner
    // keypair or re-dated while keeping the signature.
    let mut out = b"aether channel descriptor v2".to_vec();
    out.extend_from_slice(&signing_bytes(meta));
    out.extend_from_slice(&published_millis.to_be_bytes());
    out.extend_from_slice(&expires_millis.to_be_bytes());
    for field in [&owner.signing_public, &owner.kem_public] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// A public channel's discovery descriptor, hybrid-signed by the
/// owner identity (Ed25519 + ML-DSA-65 — the PQ audit found the
/// descriptor previously existed only as unsigned
/// [`signing_bytes`] with no record carrying a signature at all).
///
/// The carried [`ChannelMeta`] always has an empty `join_secret`:
/// the secret is a join credential and must never be published;
/// [`Self::sign`] strips it and [`Self::from_bytes`] can never
/// produce one. The signature binds the meta *and* the owner
/// public identity. Without an expected fingerprint a descriptor
/// is only self-consistent (anyone can mint a channel); joiners
/// who know the owner must pass it to [`Self::verify`], exactly
/// as with prekey bundles.
///
/// Size honesty: keys + signature alone are ~6.5 KiB, far past
/// the 1000-byte BEP 44 value cap, so this record cannot be one
/// DHT mutable item — `crate::channel_dht` publishes it as a
/// chunked record (manifest + ≤1000-byte chunks) under slots
/// derived from the channel id, and the outer BEP 44 Ed25519
/// slot signature remains protocol-forced classical while this
/// inner hybrid signature is the authentication that counts.
/// Anyone who knows the channel id can fetch it and learn the
/// title/description/owner endpoint id — that is what "public"
/// means here; there is still no directory or global search,
/// so discovery starts from the link/QR (or a known id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedChannelDescriptor {
    /// Channel metadata, `join_secret` always empty.
    pub meta: ChannelMeta,
    /// Owner public identity the signature verifies against.
    pub owner: PublicIdentity,
    /// When this descriptor was signed for publish, Unix millis.
    pub published_millis: u64,
    /// When it stops verifying, Unix millis (signed).
    pub expires_millis: u64,
    /// Owner hybrid signature over the canonical descriptor bytes.
    pub signature: Vec<u8>,
}

impl SignedChannelDescriptor {
    /// Sign a public channel's descriptor with the owner identity,
    /// stripping the join secret from the carried meta. The
    /// descriptor expires [`CHANNEL_DESCRIPTOR_TTL_MILLIS`]
    /// after `now_millis`; the owner republishes while online.
    ///
    /// # Errors
    /// Private channels (they publish nothing), empty
    /// channel/owner ids, a zero publish stamp, or oversized
    /// string fields.
    pub fn sign(meta: &ChannelMeta, owner: &Identity, now_millis: u64) -> Result<Self> {
        if now_millis == 0 {
            return Err(MessagingError::Invalid(
                "channel descriptor needs a publish time".into(),
            ));
        }
        if meta.visibility != ChannelVisibility::Public {
            return Err(MessagingError::Invalid(
                "private channels publish no descriptor".into(),
            ));
        }
        if meta.channel_id.is_empty() || meta.owner_id.is_empty() {
            return Err(MessagingError::Invalid(
                "channel descriptor needs channel and owner ids".into(),
            ));
        }
        for field in [
            &meta.channel_id,
            &meta.title,
            &meta.description,
            &meta.owner_id,
        ] {
            if field.len() > DESCRIPTOR_MAX_FIELD_BYTES {
                return Err(MessagingError::Invalid(
                    "channel descriptor field too large".into(),
                ));
            }
        }
        let mut meta = meta.clone();
        meta.join_secret = SecretString::default();
        let owner_public = owner.to_public_identity();
        let expires_millis = now_millis.saturating_add(CHANNEL_DESCRIPTOR_TTL_MILLIS);
        let signature = owner
            .sign(&descriptor_signing_bytes(
                &meta,
                &owner_public,
                now_millis,
                expires_millis,
            ))
            .to_bytes();
        Ok(Self {
            meta,
            owner: owner_public,
            published_millis: now_millis,
            expires_millis,
            signature,
        })
    }

    /// Fingerprint of the owner identity this descriptor binds.
    #[must_use]
    pub fn owner_fingerprint(&self) -> String {
        self.owner.fingerprint()
    }

    /// Verify the descriptor at `now_millis`: public
    /// visibility, signed freshness (not expired, not
    /// future-dated past skew, lifetime within the TTL cap),
    /// exact key / signature shapes, the hybrid signature
    /// (both Ed25519 and ML-DSA-65 halves), and — when given —
    /// that the owner fingerprint is the contact the joiner
    /// meant.
    ///
    /// # Errors
    /// On any malformed, private, stale, mismatched or forged
    /// descriptor.
    pub fn verify(&self, expected_owner_fingerprint: Option<&str>, now_millis: u64) -> Result<()> {
        if self.published_millis == 0
            || self.expires_millis <= self.published_millis
            || self.expires_millis - self.published_millis > CHANNEL_DESCRIPTOR_TTL_MILLIS
            || self.expires_millis <= now_millis
            || self.published_millis > now_millis.saturating_add(CHANNEL_FRAME_MAX_SKEW_MILLIS)
        {
            return Err(MessagingError::Invalid(
                "channel descriptor is expired or future-dated".into(),
            ));
        }
        if self.meta.visibility != ChannelVisibility::Public {
            return Err(MessagingError::Invalid(
                "private channel descriptor must not exist".into(),
            ));
        }
        if !self.meta.join_secret.is_empty() {
            return Err(MessagingError::Invalid(
                "channel descriptor carries a join secret".into(),
            ));
        }
        if self.owner.signing_public.len() != DESCRIPTOR_SIGNING_PUBLIC_LEN
            || self.owner.kem_public.len() != DESCRIPTOR_KEM_PUBLIC_LEN
            || self.signature.len() != DESCRIPTOR_SIGNATURE_LEN
        {
            return Err(MessagingError::Invalid(
                "channel descriptor field has the wrong length".into(),
            ));
        }
        if let Some(expected) = expected_owner_fingerprint
            && self.owner_fingerprint() != expected
        {
            return Err(MessagingError::Invalid(
                "channel descriptor owner fingerprint mismatch".into(),
            ));
        }
        let verifying = HybridVerifyingKey::from_bytes(&self.owner.signing_public)
            .map_err(MessagingError::Crypto)?;
        HybridKemPublicKey::from_bytes(&self.owner.kem_public).map_err(MessagingError::Crypto)?;
        let signature =
            HybridSignature::from_bytes(&self.signature).map_err(MessagingError::Crypto)?;
        HybridSigningKeypair::verify(
            &verifying,
            &descriptor_signing_bytes(
                &self.meta,
                &self.owner,
                self.published_millis,
                self.expires_millis,
            ),
            &signature,
        )
        .map_err(MessagingError::Crypto)
    }

    /// Serialise the descriptor record (chunked-deposit payload;
    /// see the size honesty note on the type).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = CHANNEL_DESCRIPTOR_MAGIC.to_vec();
        out.push(CHANNEL_DESCRIPTOR_VERSION);
        field(&mut out, self.meta.channel_id.as_bytes());
        field(&mut out, self.meta.title.as_bytes());
        field(&mut out, self.meta.description.as_bytes());
        field(&mut out, self.meta.owner_id.as_bytes());
        out.push(match self.meta.visibility {
            ChannelVisibility::Private => 0,
            ChannelVisibility::Public => 1,
        });
        out.push(match self.meta.join_policy {
            JoinPolicy::Open => 0,
            JoinPolicy::Approval => 1,
        });
        out.push(u8::from(self.meta.comments_enabled));
        out.extend_from_slice(&self.meta.created_millis.to_be_bytes());
        out.extend_from_slice(&self.published_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_millis.to_be_bytes());
        field(&mut out, &self.owner.signing_public);
        field(&mut out, &self.owner.kem_public);
        field(&mut out, &self.signature);
        out
    }

    /// Parse bytes from [`Self::to_bytes`], strictly. Structural
    /// only — call [`Self::verify`] before trusting the meta.
    ///
    /// # Errors
    /// On malformed, truncated, oversized or trailing input.
    #[expect(clippy::too_many_lines)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        fn invalid(message: &str) -> MessagingError {
            MessagingError::Invalid(message.into())
        }
        struct Reader<'a> {
            bytes: &'a [u8],
            offset: usize,
        }
        impl Reader<'_> {
            fn take(&mut self, len: usize) -> Result<&[u8]> {
                let end = self
                    .offset
                    .checked_add(len)
                    .filter(|end| *end <= self.bytes.len())
                    .ok_or_else(|| invalid("truncated channel descriptor"))?;
                let slice = &self.bytes[self.offset..end];
                self.offset = end;
                Ok(slice)
            }
            fn u8(&mut self) -> Result<u8> {
                Ok(self.take(1)?[0])
            }
            fn field(&mut self, max: usize) -> Result<Vec<u8>> {
                let len = u32::from_be_bytes(
                    self.take(4)?
                        .try_into()
                        .map_err(|_| invalid("bad descriptor field length"))?,
                ) as usize;
                if len > max {
                    return Err(invalid("channel descriptor field too large"));
                }
                Ok(self.take(len)?.to_vec())
            }
            fn text(&mut self) -> Result<String> {
                String::from_utf8(self.field(DESCRIPTOR_MAX_FIELD_BYTES)?)
                    .map_err(|_| invalid("channel descriptor field is not UTF-8"))
            }
        }
        let mut reader = Reader { bytes, offset: 0 };
        if reader.take(6)? != CHANNEL_DESCRIPTOR_MAGIC {
            return Err(invalid("bad channel descriptor magic"));
        }
        if reader.u8()? != CHANNEL_DESCRIPTOR_VERSION {
            return Err(invalid("unsupported channel descriptor version"));
        }
        let channel_id = reader.text()?;
        let title = reader.text()?;
        let description = reader.text()?;
        let owner_id = reader.text()?;
        let visibility = match reader.u8()? {
            0 => ChannelVisibility::Private,
            1 => ChannelVisibility::Public,
            _ => return Err(invalid("bad channel visibility byte")),
        };
        let join_policy = match reader.u8()? {
            0 => JoinPolicy::Open,
            1 => JoinPolicy::Approval,
            _ => return Err(invalid("bad channel join policy byte")),
        };
        let comments_enabled = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("bad channel comments byte")),
        };
        let created_millis = u64::from_be_bytes(
            reader
                .take(8)?
                .try_into()
                .map_err(|_| invalid("bad channel creation time"))?,
        );
        let published_millis = u64::from_be_bytes(
            reader
                .take(8)?
                .try_into()
                .map_err(|_| invalid("bad channel descriptor publish time"))?,
        );
        let expires_millis = u64::from_be_bytes(
            reader
                .take(8)?
                .try_into()
                .map_err(|_| invalid("bad channel descriptor expiry"))?,
        );
        let owner = PublicIdentity {
            signing_public: reader.field(DESCRIPTOR_SIGNING_PUBLIC_LEN)?,
            kem_public: reader.field(DESCRIPTOR_KEM_PUBLIC_LEN)?,
        };
        if owner.signing_public.len() != DESCRIPTOR_SIGNING_PUBLIC_LEN
            || owner.kem_public.len() != DESCRIPTOR_KEM_PUBLIC_LEN
        {
            return Err(invalid("channel descriptor key has the wrong length"));
        }
        let signature = reader.field(DESCRIPTOR_SIGNATURE_LEN)?;
        if signature.len() != DESCRIPTOR_SIGNATURE_LEN {
            return Err(invalid("channel descriptor signature has the wrong length"));
        }
        if reader.offset != bytes.len() {
            return Err(invalid("trailing bytes after channel descriptor"));
        }
        Ok(Self {
            meta: ChannelMeta {
                channel_id,
                title,
                description,
                owner_id,
                visibility,
                join_policy,
                comments_enabled,
                join_secret: SecretString::default(),
                created_millis,
            },
            owner,
            published_millis,
            expires_millis,
            signature,
        })
    }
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
        assert!(s.check_comment("alice").is_ok());
        assert!(s.accept_remote_comment("alice"));
        assert!(s.check_comment("outsider").is_err());
        assert!(!s.accept_remote_comment("outsider"));
        // Owner cannot strand the channel while alice remains.
        assert!(!s.leave("owner"));
        assert!(s.leave("alice"));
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
    fn default_and_ghost_states_fail_closed_without_panic() {
        let mut empty = ChannelState::default();
        assert_eq!(empty.join_link(), "");
        assert!(matches!(
            empty.request_join("alice", ""),
            JoinOutcome::Rejected(_)
        ));
        assert!(!empty.can_leave("alice"));
        assert_eq!(empty.leave_rotator("alice"), None);
        assert!(!empty.set_visibility("alice", ChannelVisibility::Public));
        let frame = ChannelFrame::leave("chan-1".into(), "alice".into());
        assert!(
            empty
                .apply_remote_frame("alice", "alice", &frame)
                .starts_with("ignored")
        );

        // Banned/ghost admins and a non-subscriber owner keep
        // no powers; an admin cannot ban a fellow admin.
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        s.request_join("alice", "s3cret");
        s.request_join("bob", "s3cret");
        assert!(s.promote_admin("owner", "alice"));
        assert!(!s.ban("alice", "owner"));
        assert!(s.promote_admin("owner", "bob"));
        assert!(!s.ban("alice", "bob"), "admin cannot ban fellow admin");
        s.banned.insert("alice".into());
        assert!(!s.is_admin("alice") && !s.can_post("alice"));
        assert!(s.invite("alice", "carol").is_err());
        s.subscribers.remove("owner");
        assert!(!s.is_owner("owner"));
        assert!(!s.set_visibility("owner", ChannelVisibility::Private));
        // Empty stored secret never matches an empty presentation.
        let mut no_secret = state(ChannelVisibility::Public, JoinPolicy::Open);
        no_secret.meta.as_mut().unwrap().join_secret = "".into();
        assert!(matches!(
            no_secret.request_join("mallory", ""),
            JoinOutcome::Rejected(_)
        ));
        // Signing bytes are field-unambiguous.
        let mut a = state(ChannelVisibility::Public, JoinPolicy::Open)
            .meta
            .unwrap();
        let mut b = a.clone();
        a.title = "x|y".into();
        a.description = "z".into();
        b.title = "x".into();
        b.description = "y|z".into();
        assert_ne!(signing_bytes(&a), signing_bytes(&b));
        // A leave frame smuggling a join secret is malformed.
        let mut smuggled = ChannelFrame::leave("chan-1".into(), "alice".into());
        smuggled.join_secret = Some("s3cret".into());
        assert!(ChannelFrame::from_custom_frame(&smuggled.to_custom_frame().unwrap()).is_err());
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

    #[test]
    fn join_and_leave_frames_are_admin_only_and_rejoin_is_distinct() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        assert_eq!(s.request_join("alice", "s3cret"), JoinOutcome::Joined);
        // A join request delivered to a plain subscriber must
        // not add the joiner (the app would hand them the
        // group key + history on a "joined" outcome).
        let join = ChannelFrame::join_request("chan-1".into(), "mallory".into(), "s3cret".into());
        assert_eq!(
            s.apply_remote_frame("alice", "mallory", &join),
            "ignored: join requests go to admins only"
        );
        assert!(!s.subscribers.contains("mallory"));
        // Same for a leave frame reaching a subscriber.
        let leave = ChannelFrame::leave("chan-1".into(), "alice".into());
        assert_eq!(
            s.apply_remote_frame("alice", "alice", &leave),
            "ignored: leave frames go to admins only"
        );
        assert!(s.subscribers.contains("alice"));
        // An existing subscriber re-requesting is distinct
        // from a new join, so no key/history re-push triggers.
        assert_eq!(
            s.request_join("alice", "s3cret"),
            JoinOutcome::AlreadyJoined
        );
        let rejoin = ChannelFrame::join_request("chan-1".into(), "alice".into(), "s3cret".into());
        assert_eq!(
            s.apply_remote_frame("owner", "alice", &rejoin),
            "already subscribed"
        );
    }

    #[test]
    fn reported_view_counts_are_clipped_to_subscriber_count() {
        let mut s = state(ChannelVisibility::Public, JoinPolicy::Open);
        s.request_join("alice", "s3cret");
        // Roster is owner + alice: a forged/poisoned report
        // cannot pin the count above the possible viewers.
        assert!(s.merge_reported_view_count("p1", u64::MAX));
        assert_eq!(s.view_count("p1"), 2);
        let post = Uuid::now_v7();
        let forged =
            ChannelFrame::view_count("chan-1".into(), "owner".into(), &post.to_string(), 99);
        assert_eq!(
            s.apply_remote_frame("alice", "owner", &forged),
            "view count updated"
        );
        assert_eq!(s.view_count(&post.to_string()), 2);
        // A non-UUID post id is malformed on the wire.
        let mut bad = ChannelFrame::view("chan-1".into(), "alice".into(), post);
        bad.post_id = Some("not-a-uuid".into());
        assert!(ChannelFrame::from_custom_frame(&bad.to_custom_frame().unwrap()).is_err());
    }

    #[test]
    fn signed_descriptor_is_hybrid_and_never_carries_join_secret() {
        let owner = Identity::generate();
        let meta = state(ChannelVisibility::Public, JoinPolicy::Approval)
            .meta
            .unwrap();
        let descriptor = SignedChannelDescriptor::sign(&meta, &owner, 10_000).unwrap();
        assert!(descriptor.meta.join_secret.is_empty());
        assert_eq!(descriptor.owner_fingerprint(), owner.fingerprint());
        descriptor
            .verify(Some(&owner.fingerprint()), 11_000)
            .unwrap();
        assert_eq!(descriptor.published_millis, 10_000);
        assert_eq!(
            descriptor.expires_millis,
            10_000 + CHANNEL_DESCRIPTOR_TTL_MILLIS
        );
        // Keys + hybrid signature cannot fit one BEP 44 value;
        // publishing needs a chunked deposit (type docs).
        let bytes = descriptor.to_bytes();
        assert!(bytes.len() > 1000);
        assert!(
            !bytes
                .windows(b"s3cret".len())
                .any(|window| window == b"s3cret"),
            "join secret must never appear in a published descriptor"
        );
        let parsed = SignedChannelDescriptor::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, descriptor);
        parsed.verify(None, 11_000).unwrap();

        // Tampered title breaks the hybrid signature.
        let mut tampered = parsed.clone();
        tampered.meta.title = "Forged".into();
        assert!(tampered.verify(None, 11_000).is_err());
        // Flipping a byte in the ML-DSA half (past the 64-byte
        // Ed25519 half) also breaks it: not classical-only.
        let mut pq_tampered = parsed.clone();
        pq_tampered.signature[100] ^= 1;
        assert!(pq_tampered.verify(None, 11_000).is_err());
        // A descriptor minted by a stranger is self-consistent
        // but fails the expected-owner check.
        let stranger = Identity::generate();
        assert!(
            parsed
                .verify(Some(&stranger.fingerprint()), 11_000)
                .is_err()
        );
        // Private channels sign nothing.
        let private = state(ChannelVisibility::Private, JoinPolicy::Open)
            .meta
            .unwrap();
        assert!(SignedChannelDescriptor::sign(&private, &owner, 10_000).is_err());
        // Signed freshness: expired and re-dated descriptors
        // never verify, so a squatter replaying stale bytes
        // under a fresh manifest gains nothing.
        assert!(
            parsed
                .verify(None, 10_000 + CHANNEL_DESCRIPTOR_TTL_MILLIS)
                .is_err()
        );
        let mut redated = parsed.clone();
        redated.expires_millis += CHANNEL_DESCRIPTOR_TTL_MILLIS;
        assert!(redated.verify(None, 11_000).is_err());
        // Trailing bytes are refused.
        let mut trailing = bytes;
        trailing.push(0);
        assert!(SignedChannelDescriptor::from_bytes(&trailing).is_err());
    }
}
