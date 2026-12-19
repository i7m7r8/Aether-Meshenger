//! Channels v2: all channel types on the existing private broadcast.
//!
//! Drop-in target: `crates/aether-messaging/src/channels_v2.rs`
//! (or extend `channels.rs`). Std-only; add serde derives at
//! integration. Existing base (already DONE, do not rebuild):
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
//!   directory, no global search index, no guaranteed history for
//!   late joiners (history = whatever an admin peer replays).
//! - Subscriber cap = group cap (`PRACTICAL_MEMBER_CAP = 200`):
//!   every post fans out per subscriber over 1:1 ratchets.
//!   Never claim Telegram-scale/unlimited.
//! - View counts are self-reported by subscribers (signed receipt),
//!   deduplicated per peer; they are not server-verified.

use std::collections::{BTreeMap, BTreeSet};

pub const CHANNEL_LINK_PREFIX: &str = "aether://channel/";
pub const MAX_CHANNEL_SUBSCRIBERS: usize = 200; // = group PRACTICAL_MEMBER_CAP

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelVisibility {
    /// Invite-only: creator/admin adds subscribers (current behaviour).
    Private,
    /// Link/QR joinable; signed descriptor published to DHT.
    Public,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinPolicy {
    /// Link holder joins immediately (key sent by an online admin).
    Open,
    /// Link holder requests; owner/admin approves (contact-request
    /// pattern: request -> accept is enough, no double verify).
    Approval,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelMeta {
    pub channel_id: String, // group/conversation UUID string
    pub title: String,
    pub description: String,
    pub owner_id: String,
    pub visibility: ChannelVisibility,
    pub join_policy: JoinPolicy,
    pub comments_enabled: bool,
    /// Rotating join secret in the link; rotate to revoke old links.
    pub join_secret: String,
    pub created_millis: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinOutcome {
    Joined,
    PendingApproval,
    Rejected(&'static str),
}

#[derive(Clone, Debug, Default)]
pub struct ChannelState {
    pub meta: Option<ChannelMeta>,
    pub admins: BTreeSet<String>,
    pub subscribers: BTreeSet<String>,
    pub pending_join: BTreeSet<String>,
    pub banned: BTreeSet<String>,
    /// post_id -> set of viewer peer ids (deduped view count).
    pub views: BTreeMap<String, BTreeSet<String>>,
}

impl ChannelState {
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
    pub fn is_admin(&self, peer: &str) -> bool {
        self.admins.contains(peer)
    }
    pub fn can_post(&self, peer: &str) -> bool {
        self.is_admin(peer) && !self.banned.contains(peer)
    }
    pub fn can_comment(&self, peer: &str) -> bool {
        self.meta().comments_enabled
            && self.subscribers.contains(peer)
            && !self.banned.contains(peer)
    }

    /// Shareable link (QR-encode this exact string, reuse invite_qr).
    /// Private channels still get a link, but join requires approval
    /// regardless of policy — link alone never grants the group key.
    pub fn join_link(&self) -> String {
        format!(
            "{}{}?s={}",
            CHANNEL_LINK_PREFIX,
            self.meta().channel_id,
            self.meta().join_secret
        )
    }

    /// Parse `aether://channel/<id>?s=<secret>`.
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
        if self.subscribers.len() >= MAX_CHANNEL_SUBSCRIBERS {
            return JoinOutcome::Rejected("channel is full (200 subscriber limit)");
        }
        let needs_approval = self.meta().visibility == ChannelVisibility::Private
            || self.meta().join_policy == JoinPolicy::Approval;
        if needs_approval {
            self.pending_join.insert(peer.to_string());
            JoinOutcome::PendingApproval
        } else {
            self.subscribers.insert(peer.to_string());
            JoinOutcome::Joined
        }
    }

    /// Owner/admin approves a pending join (accept is enough).
    pub fn approve_join(&mut self, caller: &str, peer: &str) -> bool {
        if !self.is_admin(caller) || !self.pending_join.remove(peer) {
            return false;
        }
        if self.subscribers.len() >= MAX_CHANNEL_SUBSCRIBERS {
            return false;
        }
        self.subscribers.insert(peer.to_string());
        true
    }

    /// Subscriber leaves on their own (missing today). Caller then
    /// rotates the group key (existing remove-member path) so the
    /// leaver cannot read future posts.
    pub fn leave(&mut self, peer: &str) -> bool {
        if peer == self.meta().owner_id {
            return false; // owner must transfer ownership or delete
        }
        self.admins.remove(peer);
        self.pending_join.remove(peer);
        self.subscribers.remove(peer)
    }

    /// Revoke all outstanding links (admin only).
    pub fn rotate_join_secret(&mut self, caller: &str, new_secret: String) -> bool {
        if !self.is_admin(caller) || new_secret.is_empty() {
            return false;
        }
        if let Some(m) = &mut self.meta {
            m.join_secret = new_secret;
        }
        true
    }

    /// Record a signed view receipt; returns deduped view count.
    pub fn record_view(&mut self, post_id: &str, viewer: &str) -> usize {
        if !self.subscribers.contains(viewer) {
            return self.view_count(post_id);
        }
        let set = self.views.entry(post_id.to_string()).or_default();
        set.insert(viewer.to_string());
        set.len()
    }
    pub fn view_count(&self, post_id: &str) -> usize {
        self.views.get(post_id).map_or(0, BTreeSet::len)
    }
}

/// Signed descriptor published to DHT for public channels only.
/// Sign `signing_bytes()` with the owner hybrid key (aether-crypto);
/// joiners verify against `owner_id` before trusting title/policy.
/// Private channels publish NOTHING.
pub fn signing_bytes(meta: &ChannelMeta) -> Vec<u8> {
    format!(
        "aether-channel-v1|{}|{}|{}|{:?}|{:?}|{}",
        meta.channel_id,
        meta.owner_id,
        meta.title,
        meta.visibility,
        meta.join_policy,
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
}
