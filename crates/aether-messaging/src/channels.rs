//! Broadcast channels: create, post, subscribe, convert.
//!
//! A channel is a [`Group`] with `is_channel == true`: the creator
//! is owner and admin, every other member is a subscriber who can
//! read but never post. Channels use the same transport as groups —
//! one shared group key, fanned out to each subscriber over their
//! 1:1 Double Ratchet, no server fan-out — so the same practical
//! member cap applies (see [`crate::group`]).
//!
//! Conversion between group and channel is owner-only, and the
//! member list is unchanged by conversion: subscribers of a channel
//! converted to a group become ordinary members who can post, and
//! members of a group converted to a channel become subscribers
//! who can only read until an admin posts.
//!
//! All functions here are pure over [`Group`] / [`GroupRecord`]
//! (see [`crate::roles::GroupShape`]); persistence and key
//! distribution are the caller's job.

use aether_store::GroupRecord;
use uuid::Uuid;

use crate::{
    MessagingError, Result, now_millis,
    roles::{GroupShape, GroupShapeMut, is_admin, is_owner},
    types::{ConversationKind, Group},
};

/// Create a channel: a [`Group`] with `is_channel == true`, the
/// creator as owner and sole admin, and the creator plus the given
/// subscribers as members. Subscriber ids are deduplicated and
/// sorted; the creator is never listed twice.
///
/// # Errors
///
/// Returns an error when the channel name is empty.
pub fn create_channel(name: &str, creator_id: &str, subscribers: Vec<String>) -> Result<Group> {
    let name = name.trim();
    if name.is_empty() {
        return Err(MessagingError::Invalid("enter a channel name".into()));
    }
    if creator_id.is_empty() {
        return Err(MessagingError::Invalid(
            "a channel creator peer id must not be empty".into(),
        ));
    }
    let mut members: Vec<String> = subscribers
        .into_iter()
        .filter(|subscriber| !subscriber.is_empty() && subscriber != creator_id)
        .collect();
    members.sort();
    members.dedup();
    members.insert(0, creator_id.to_string());
    Ok(Group {
        id: Uuid::now_v7(),
        name: name.to_string(),
        members,
        admins: vec![creator_id.to_string()],
        owner_id: Some(creator_id.to_string()),
        is_channel: true,
    })
}

/// Create the store record for a new channel, mirroring
/// [`create_channel`]. The caller persists it with the store.
///
/// # Errors
///
/// Returns an error when the channel name is empty.
pub fn create_channel_record(
    name: &str,
    creator_id: &str,
    subscribers: Vec<String>,
) -> Result<GroupRecord> {
    let channel = create_channel(name, creator_id, subscribers)?;
    Ok(GroupRecord {
        id: channel.id.to_string(),
        name: channel.name,
        members: channel.members,
        admins: channel.admins,
        owner_id: channel.owner_id,
        is_channel: true,
        created_millis: now_millis(),
    })
}

/// The subscriber list of a channel (or the member list of a
/// group): every member, owner and admins included. Subscribers
/// receive channel posts; they cannot post themselves.
#[must_use]
pub fn subscribers(group: &impl GroupShape) -> &[String] {
    group.members()
}

/// Whether `peer` may post in this channel: the owner and admins
/// may; subscribers may not. Returns `false` for a group (use
/// [`can_post`](crate::roles::can_post) for groups) and for
/// non-members.
#[must_use]
pub fn channel_can_post(group: &impl GroupShape, peer: &str) -> bool {
    group.is_channel() && is_admin(group, peer)
}

/// The channel posting rule as a checked decision, with a message
/// the UI can show when a send is refused.
///
/// # Errors
///
/// Returns an error when the group is not a channel, or when
/// `peer` is not an admin of the channel.
pub fn check_channel_post(group: &impl GroupShape, peer: &str) -> Result<()> {
    if !group.is_channel() {
        return Err(MessagingError::Invalid(
            "this is a group, not a channel".into(),
        ));
    }
    if channel_can_post(group, peer) {
        Ok(())
    } else {
        Err(MessagingError::Invalid(
            "only channel admins can post in this channel".into(),
        ))
    }
}

/// The conversation kind for a group: [`ConversationKind::Channel`]
/// for channels, [`ConversationKind::Group`] otherwise.
#[must_use]
pub fn conversation_kind(group: &impl GroupShape) -> ConversationKind {
    if group.is_channel() {
        ConversationKind::Channel
    } else {
        ConversationKind::Group
    }
}

/// Convert a group into a broadcast channel. Only the owner may
/// convert. Members become subscribers: from now on only the owner
/// and admins may post. The member and admin lists are unchanged.
///
/// # Errors
///
/// Returns an error when the caller is not the owner, or when the
/// group is already a channel.
pub fn convert_to_channel(group: &mut impl ChannelShapeMut, caller: &str) -> Result<()> {
    if !is_owner(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner can convert it to a channel".into(),
        ));
    }
    if group.is_channel() {
        return Err(MessagingError::Invalid("this is already a channel".into()));
    }
    group.set_is_channel(true);
    Ok(())
}

/// Convert a channel back into a group. Only the owner may
/// convert. Subscribers become ordinary members who can all post
/// again. The member and admin lists are unchanged.
///
/// # Errors
///
/// Returns an error when the caller is not the owner, or when the
/// group is not a channel.
pub fn convert_to_group(group: &mut impl ChannelShapeMut, caller: &str) -> Result<()> {
    if !is_owner(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner can convert it back to a group".into(),
        ));
    }
    if !group.is_channel() {
        return Err(MessagingError::Invalid("this is already a group".into()));
    }
    group.set_is_channel(false);
    Ok(())
}

/// Mutable channel flag, for the conversion functions. [`Group`]
/// and [`GroupRecord`] both expose it through this trait so the
/// conversion functions stay generic over the two group types.
pub trait ChannelShapeMut: GroupShapeMut {
    /// Set the channel flag.
    fn set_is_channel(&mut self, is_channel: bool);
}

impl ChannelShapeMut for Group {
    fn set_is_channel(&mut self, is_channel: bool) {
        self.is_channel = is_channel;
    }
}

impl ChannelShapeMut for GroupRecord {
    fn set_is_channel(&mut self, is_channel: bool) {
        self.is_channel = is_channel;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::{Role, can_post, promote, role_of};

    fn channel() -> Group {
        create_channel("announcements", "owner", vec!["alice".into(), "bob".into()]).unwrap()
    }

    #[test]
    fn create_channel_sets_owner_admin_and_subscribers() {
        let ch = channel();
        assert!(ch.is_channel);
        assert_eq!(ch.owner_id.as_deref(), Some("owner"));
        assert_eq!(ch.admins, vec!["owner".to_string()]);
        assert_eq!(
            ch.members,
            vec!["owner".to_string(), "alice".to_string(), "bob".to_string()]
        );
        assert_eq!(conversation_kind(&ch), ConversationKind::Channel);
        assert_eq!(subscribers(&ch).len(), 3);
    }

    #[test]
    fn create_channel_dedupes_and_never_lists_creator_twice() {
        let ch = create_channel(
            "news",
            "owner",
            vec!["bob".into(), "owner".into(), "bob".into(), "alice".into()],
        )
        .unwrap();
        assert_eq!(
            ch.members,
            vec!["owner".to_string(), "alice".to_string(), "bob".to_string()]
        );
    }

    #[test]
    fn create_channel_rejects_empty_creator_and_drops_empty_subscribers() {
        assert!(create_channel("news", "", vec![]).is_err());
        let ch = create_channel("news", "owner", vec![String::new(), "alice".into()]).unwrap();
        assert_eq!(ch.members, vec!["owner".to_string(), "alice".to_string()]);
    }

    #[test]
    fn create_channel_rejects_empty_name() {
        assert!(create_channel("", "owner", vec![]).is_err());
        assert!(create_channel("   ", "owner", vec![]).is_err());
    }

    #[test]
    fn create_channel_record_mirrors_channel() {
        let record = create_channel_record("news", "owner", vec!["alice".into()]).unwrap();
        assert!(record.is_channel);
        assert_eq!(record.owner_id.as_deref(), Some("owner"));
        assert_eq!(record.admins, vec!["owner".to_string()]);
        assert_eq!(
            record.members,
            vec!["owner".to_string(), "alice".to_string()]
        );
        assert!(Uuid::parse_str(&record.id).is_ok());
    }

    #[test]
    fn channel_posting_owner_and_admins_only() {
        let mut ch = channel();
        assert!(channel_can_post(&ch, "owner"));
        assert!(!channel_can_post(&ch, "alice"));
        assert!(!channel_can_post(&ch, "outsider"));
        assert!(check_channel_post(&ch, "owner").is_ok());
        let err = check_channel_post(&ch, "alice").unwrap_err();
        assert!(err.to_string().contains("only channel admins can post"));
        // A promoted subscriber can post; a plain group member cannot.
        promote(&mut ch, "owner", "alice").unwrap();
        assert_eq!(role_of(&ch, "alice"), Some(Role::Admin));
        assert!(channel_can_post(&ch, "alice"));
        assert!(check_channel_post(&ch, "alice").is_ok());
    }

    #[test]
    fn check_channel_post_rejects_non_channel() {
        let mut ch = channel();
        convert_to_group(&mut ch, "owner").unwrap();
        assert!(!channel_can_post(&ch, "owner"));
        assert!(check_channel_post(&ch, "owner").is_err());
        // The generic group posting rule still allows members.
        assert!(can_post(&ch, "alice"));
    }

    #[test]
    fn convert_group_to_channel_and_back_is_owner_only() {
        let mut g = Group {
            id: Uuid::now_v7(),
            name: "chat".to_string(),
            members: vec!["owner".to_string(), "alice".to_string()],
            admins: vec![],
            owner_id: Some("owner".to_string()),
            is_channel: false,
        };
        assert!(convert_to_channel(&mut g, "alice").is_err());
        assert!(convert_to_channel(&mut g, "owner").is_ok());
        assert!(g.is_channel);
        assert_eq!(conversation_kind(&g), ConversationKind::Channel);
        // Members became subscribers: they can no longer post.
        assert!(!can_post(&g, "alice"));
        assert!(can_post(&g, "owner"));
        // Converting twice fails; converting back restores posting.
        assert!(convert_to_channel(&mut g, "owner").is_err());
        assert!(convert_to_group(&mut g, "alice").is_err());
        assert!(convert_to_group(&mut g, "owner").is_ok());
        assert!(!g.is_channel);
        assert!(can_post(&g, "alice"));
        assert!(convert_to_group(&mut g, "owner").is_err());
    }

    #[test]
    fn convert_preserves_members_and_admins() {
        let mut ch = channel();
        convert_to_group(&mut ch, "owner").unwrap();
        assert_eq!(
            ch.members,
            vec!["owner".to_string(), "alice".to_string(), "bob".to_string()]
        );
        assert_eq!(ch.admins, vec!["owner".to_string()]);
        convert_to_channel(&mut ch, "owner").unwrap();
        assert_eq!(
            ch.members,
            vec!["owner".to_string(), "alice".to_string(), "bob".to_string()]
        );
    }

    #[test]
    fn convert_works_on_group_record() {
        let mut record = create_channel_record("news", "owner", vec!["alice".into()]).unwrap();
        assert!(record.is_channel);
        convert_to_group(&mut record, "owner").unwrap();
        assert!(!record.is_channel);
        assert!(convert_to_group(&mut record, "owner").is_err());
        convert_to_channel(&mut record, "owner").unwrap();
        assert!(record.is_channel);
    }

    #[test]
    fn ownerless_group_oldest_admin_can_convert() {
        let mut g = Group {
            id: Uuid::now_v7(),
            name: "legacy".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
            admins: vec!["alice".to_string()],
            owner_id: None,
            is_channel: false,
        };
        assert!(convert_to_channel(&mut g, "bob").is_err());
        assert!(convert_to_channel(&mut g, "alice").is_ok());
        assert!(g.is_channel);
    }
}
