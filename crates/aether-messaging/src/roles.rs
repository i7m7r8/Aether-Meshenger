//! Group and channel roles: who may do what, as pure functions.
//!
//! The rules live here, not in the UI, so the coordinator can call
//! them from any screen and the tests below pin every rule:
//!
//! * The **owner** is the group creator (`owner_id`). The owner
//!   outranks admins: only the owner can promote or demote admins,
//!   transfer ownership, remove an admin, or convert a group to a
//!   channel (or back).
//! * **Admins** can add and remove plain members, but cannot touch
//!   other admins or the owner.
//! * **Members** can post in a group, but cannot change membership
//!   or roles.
//! * In a **channel** only the owner and admins can post;
//!   subscribers can only read.
//! * Groups created before owners were tracked have
//!   `owner_id == None`; for those, the oldest admin (first in the
//!   admin list) acts as owner, so an ownerless group is never
//!   unmanageable.
//!
//! Every function here is pure over a [`Group`] or a
//! [`GroupRecord`]: it takes the group and the caller's peer id and
//! returns a decision or a mutated group, with no I/O, no network
//! and no store access. Key rotation on membership change is the
//! [`GroupSession`](crate::group::GroupSession) job, not this
//! module's; callers must rotate and redistribute the group key
//! after [`apply_add_member`] / [`apply_remove_member`] succeed.

use aether_store::GroupRecord;
use serde::{Deserialize, Serialize};

use crate::{MessagingError, Result, types::Group};

/// A member's role inside a group or channel.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Group creator; outranks admins.
    Owner,
    /// Admin; can manage plain members and post in channels.
    Admin,
    /// Plain member; can post in groups, read channels.
    Member,
}

/// Whether `peer` has the shape of a real peer id: non-empty,
/// bounded, and free of whitespace/control characters. A
/// forged roster entry that fails this is a ghost: it must
/// never hold a role, block an owner from leaving, or be
/// added as a member.
pub(crate) fn valid_peer_id(peer: &str) -> bool {
    !peer.is_empty()
        && peer.len() <= 256
        && !peer.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Read access to the role-relevant shape shared by [`Group`] and
/// [`GroupRecord`]. Implementations are the two group types; other
/// crates should use the free functions below instead of this trait.
pub trait GroupShape {
    /// Member peer ids.
    fn members(&self) -> &[String];
    /// Admin peer ids.
    fn admins(&self) -> &[String];
    /// Owner peer id, if tracked.
    fn owner_id(&self) -> Option<&str>;
    /// Whether this is a broadcast channel.
    fn is_channel(&self) -> bool;
}

/// Mutable access to the role-relevant shape, for the role-change
/// functions ([`promote`], [`demote`], [`transfer_ownership`],
/// [`apply_add_member`], [`apply_remove_member`]).
pub trait GroupShapeMut: GroupShape {
    /// Mutable member peer ids.
    fn members_mut(&mut self) -> &mut Vec<String>;
    /// Mutable admin peer ids.
    fn admins_mut(&mut self) -> &mut Vec<String>;
    /// Set the owner peer id.
    fn set_owner_id(&mut self, owner: Option<String>);
}

impl GroupShape for Group {
    fn members(&self) -> &[String] {
        &self.members
    }

    fn admins(&self) -> &[String] {
        &self.admins
    }

    fn owner_id(&self) -> Option<&str> {
        self.owner_id.as_deref()
    }

    fn is_channel(&self) -> bool {
        self.is_channel
    }
}

impl GroupShapeMut for Group {
    fn members_mut(&mut self) -> &mut Vec<String> {
        &mut self.members
    }

    fn admins_mut(&mut self) -> &mut Vec<String> {
        &mut self.admins
    }

    fn set_owner_id(&mut self, owner: Option<String>) {
        self.owner_id = owner;
    }
}

impl GroupShape for GroupRecord {
    fn members(&self) -> &[String] {
        &self.members
    }

    fn admins(&self) -> &[String] {
        &self.admins
    }

    fn owner_id(&self) -> Option<&str> {
        self.owner_id.as_deref()
    }

    fn is_channel(&self) -> bool {
        self.is_channel
    }
}

impl GroupShapeMut for GroupRecord {
    fn members_mut(&mut self) -> &mut Vec<String> {
        &mut self.members
    }

    fn admins_mut(&mut self) -> &mut Vec<String> {
        &mut self.admins
    }

    fn set_owner_id(&mut self, owner: Option<String>) {
        self.owner_id = owner;
    }
}

/// The peer who acts as owner: the tracked `owner_id`, or — for
/// groups created before owners were tracked — the oldest admin
/// (first in the admin list). `None` when the group has neither.
#[must_use]
pub fn effective_owner(group: &impl GroupShape) -> Option<&str> {
    // Membership is required: a roster that names an owner or
    // admin who is not a member (removed, or forged by a peer)
    // must not keep handing that peer owner powers. An empty
    // id is never a peer (`role_of` refuses it), so a forged
    // empty owner/admin entry must not block the fallback to
    // a real admin and leave the group unmanageable.
    if let Some(owner) = group.owner_id()
        && valid_peer_id(owner)
        && group.members().iter().any(|member| member == owner)
    {
        return Some(owner);
    }
    group
        .admins()
        .iter()
        .find(|admin| valid_peer_id(admin) && group.members().iter().any(|member| member == *admin))
        .map(String::as_str)
}

/// The role of `peer` in `group`: [`Role::Owner`] for the effective
/// owner, [`Role::Admin`] for any other admin, [`Role::Member`] for
/// a plain member, `None` for a peer who is not a member at all.
#[must_use]
pub fn role_of(group: &impl GroupShape, peer: &str) -> Option<Role> {
    if !valid_peer_id(peer) || !group.members().iter().any(|member| member == peer) {
        return None;
    }
    if effective_owner(group) == Some(peer) {
        Some(Role::Owner)
    } else if group.admins().iter().any(|admin| admin == peer) {
        Some(Role::Admin)
    } else {
        Some(Role::Member)
    }
}

/// Whether `peer` is the effective owner of `group`.
#[must_use]
pub fn is_owner(group: &impl GroupShape, peer: &str) -> bool {
    role_of(group, peer) == Some(Role::Owner)
}

/// Whether `peer` is an admin (or the owner) of `group`.
#[must_use]
pub fn is_admin(group: &impl GroupShape, peer: &str) -> bool {
    matches!(role_of(group, peer), Some(Role::Owner | Role::Admin))
}

/// Whether `peer` is any member of `group` (owner, admin or plain).
#[must_use]
pub fn is_member(group: &impl GroupShape, peer: &str) -> bool {
    role_of(group, peer).is_some()
}

/// Whether `peer` may post in `group`: in a channel only the owner
/// and admins may post; in a group every member may post.
/// Non-members may never post.
#[must_use]
pub fn can_post(group: &impl GroupShape, peer: &str) -> bool {
    if group.is_channel() {
        is_admin(group, peer)
    } else {
        is_member(group, peer)
    }
}

/// The posting rule as a checked decision, with a message the UI
/// can show when posting is refused.
///
/// # Errors
///
/// Returns an error when `peer` may not post: non-admins in a
/// channel, non-members anywhere.
pub fn check_can_post(group: &impl GroupShape, peer: &str) -> Result<()> {
    if can_post(group, peer) {
        Ok(())
    } else if group.is_channel() {
        Err(MessagingError::Invalid(
            "only channel admins can post in this channel".into(),
        ))
    } else {
        Err(MessagingError::Invalid(
            "only members can post in this group".into(),
        ))
    }
}

/// Whether `caller` may add a member to `group`: the owner and
/// admins may; plain members may not.
#[must_use]
pub fn can_add_member(group: &impl GroupShape, caller: &str) -> bool {
    is_admin(group, caller)
}

/// Whether `caller` may remove `target` from `group`:
/// the owner may remove anyone except themself (the owner must
/// transfer ownership first); an admin may remove plain members
/// only, never other admins or the owner; plain members may remove
/// nobody.
#[must_use]
pub fn can_remove_member(group: &impl GroupShape, caller: &str, target: &str) -> bool {
    match role_of(group, caller) {
        Some(Role::Owner) => target != caller && is_member(group, target),
        Some(Role::Admin) => role_of(group, target) == Some(Role::Member),
        _ => false,
    }
}

/// Promote `target` to admin. Only the owner may promote, and the
/// target must already be a member.
///
/// # Errors
///
/// Returns an error when the caller is not the owner, the target
/// is not a member, or the target is already an admin or the owner.
pub fn promote(group: &mut impl GroupShapeMut, caller: &str, target: &str) -> Result<()> {
    if !is_owner(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner can promote members to admin".into(),
        ));
    }
    match role_of(group, target) {
        None => Err(MessagingError::Invalid(
            "only members of the group can be promoted".into(),
        )),
        Some(Role::Owner) => Err(MessagingError::Invalid(
            "the group owner is already above admin".into(),
        )),
        Some(Role::Admin) => Err(MessagingError::Invalid(
            "that member is already an admin".into(),
        )),
        Some(Role::Member) => {
            group.admins_mut().push(target.to_string());
            Ok(())
        }
    }
}

/// Demote `target` from admin to plain member. Only the owner may
/// demote, and the owner themself cannot be demoted.
///
/// # Errors
///
/// Returns an error when the caller is not the owner, the target
/// is the owner, or the target is not an admin.
pub fn demote(group: &mut impl GroupShapeMut, caller: &str, target: &str) -> Result<()> {
    if !is_owner(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner can demote admins".into(),
        ));
    }
    if is_owner(group, target) {
        return Err(MessagingError::Invalid(
            "the group owner cannot be demoted; transfer ownership first".into(),
        ));
    }
    if !group.admins().iter().any(|admin| admin == target) {
        return Err(MessagingError::Invalid(
            "that member is not an admin".into(),
        ));
    }
    group.admins_mut().retain(|admin| admin != target);
    Ok(())
}

/// Transfer ownership of the group from `caller` to `new_owner`.
/// Only the current owner may transfer, and the new owner must
/// already be a member. The old owner stays on as an admin; the new
/// owner is added to the admin list if they were a plain member.
///
/// # Errors
///
/// Returns an error when the caller is not the owner or the new
/// owner is not a member of the group.
pub fn transfer_ownership(
    group: &mut impl GroupShapeMut,
    caller: &str,
    new_owner: &str,
) -> Result<()> {
    if !is_owner(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner can transfer ownership".into(),
        ));
    }
    if !is_member(group, new_owner) {
        return Err(MessagingError::Invalid(
            "only a member of the group can become its owner".into(),
        ));
    }
    if new_owner == caller {
        return Ok(());
    }
    if !group.admins().iter().any(|admin| admin == caller) {
        group.admins_mut().push(caller.to_string());
    }
    if !group.admins().iter().any(|admin| admin == new_owner) {
        group.admins_mut().push(new_owner.to_string());
    }
    group.set_owner_id(Some(new_owner.to_string()));
    Ok(())
}

/// Add `new_member` to the group, enforcing the add rule: only the
/// owner or an admin may add. The caller must rotate the group key
/// and distribute it afterwards (see [`GroupSession`](crate::group::GroupSession)),
/// so the new member cannot read earlier messages.
///
/// # Errors
///
/// Returns an error when the caller may not add members or the
/// peer is already a member.
pub fn apply_add_member(
    group: &mut impl GroupShapeMut,
    caller: &str,
    new_member: &str,
) -> Result<()> {
    if !can_add_member(group, caller) {
        return Err(MessagingError::Invalid(
            "only the group owner or an admin can add members".into(),
        ));
    }
    if !valid_peer_id(new_member) {
        return Err(MessagingError::Invalid(
            "a member peer id must not be empty".into(),
        ));
    }
    if is_member(group, new_member) {
        return Err(MessagingError::Invalid(
            "that peer is already a member of the group".into(),
        ));
    }
    // A newly added member starts as a plain member. A stale
    // or forged roster may still name them in `admins` (or as
    // `owner_id`) from before a removal: keeping those entries
    // would resurrect admin/owner powers the moment they are
    // re-added, bypassing promote/transfer entirely.
    group.admins_mut().retain(|admin| admin != new_member);
    if group.owner_id() == Some(new_member) {
        group.set_owner_id(None);
    }
    group.members_mut().push(new_member.to_string());
    Ok(())
}

/// Remove `target` from the group, enforcing the remove rule (see
/// [`can_remove_member`]). A removed admin loses the admin role
/// too. The caller must rotate the group key and distribute it to
/// the remaining members afterwards, so the removed member cannot
/// read later messages.
///
/// # Errors
///
/// Returns an error when the caller may not remove this member.
pub fn apply_remove_member(
    group: &mut impl GroupShapeMut,
    caller: &str,
    target: &str,
) -> Result<()> {
    if !can_remove_member(group, caller, target) {
        if role_of(group, caller) == Some(Role::Admin)
            && matches!(role_of(group, target), Some(Role::Owner | Role::Admin))
        {
            return Err(MessagingError::Invalid(
                "admins cannot remove other admins or the owner; only the owner can".into(),
            ));
        }
        if is_owner(group, caller) && target == caller {
            return Err(MessagingError::Invalid(
                "the group owner cannot remove themself; transfer ownership first".into(),
            ));
        }
        return Err(MessagingError::Invalid(
            "only the group owner or an admin can remove members".into(),
        ));
    }
    group.members_mut().retain(|member| member != target);
    group.admins_mut().retain(|admin| admin != target);
    Ok(())
}

/// Whether `peer` may leave `group` on their own: any member
/// may, except the owner while other members remain — the
/// owner must transfer ownership first, so the group is never
/// left ownerless. A sole-member owner may leave (the group
/// dissolves with them).
#[must_use]
pub fn can_leave(group: &impl GroupShape, peer: &str) -> bool {
    // Distinct other members, not roster length: a duplicated
    // sole-owner entry must not strand the owner forever, and
    // neither must a forged empty-id ghost entry.
    is_member(group, peer)
        && !(is_owner(group, peer)
            && group
                .members()
                .iter()
                .any(|member| valid_peer_id(member) && member != peer))
}

/// Leave `group`: remove `peer` from members and admins,
/// enforcing [`can_leave`]. The caller must notify the
/// remaining members and the designated rotator (see
/// [`leave_rotator`]) must rotate the group key afterwards,
/// so the leaver cannot read later messages.
///
/// # Errors
///
/// Returns an error when `peer` is not a member, or is the
/// owner with other members remaining.
pub fn apply_leave(group: &mut impl GroupShapeMut, peer: &str) -> Result<()> {
    if !is_member(group, peer) {
        return Err(MessagingError::Invalid(
            "only a member of the group can leave it".into(),
        ));
    }
    if is_owner(group, peer)
        && group
            .members()
            .iter()
            .any(|member| valid_peer_id(member) && member != peer)
    {
        return Err(MessagingError::Invalid(
            "the group owner cannot leave while members remain; transfer ownership first".into(),
        ));
    }
    let was_tracked_owner = group.owner_id() == Some(peer);
    group.members_mut().retain(|member| member != peer);
    group.admins_mut().retain(|admin| admin != peer);
    // The tracked owner only leaves a dissolved group (see
    // above); clear the pointer even if ghost entries remain,
    // so re-adding them later cannot resurrect ownership.
    if was_tracked_owner || group.members().is_empty() || group.owner_id() == Some("") {
        group.set_owner_id(None);
    }
    Ok(())
}

/// Who rotates the group key after `leaver` leaves: the
/// owner, or — when the owner is the leaver / there is no
/// tracked owner — the lexicographically smallest remaining
/// admin. Deterministic on every device from the same
/// roster, so exactly one member rotates (two rotations at
/// the same epoch would fork the key). `None` when no
/// owner/admin remains: nobody may rotate (higher-epoch key
/// frames are only accepted from owner/admin), so the
/// leaver is simply excluded from future fan-out until an
/// admin is appointed.
#[must_use]
pub fn leave_rotator(group: &impl GroupShape, leaver: &str) -> Option<String> {
    if let Some(owner) = effective_owner(group)
        && owner != leaver
        && is_member(group, owner)
    {
        return Some(owner.to_string());
    }
    group
        .admins()
        .iter()
        .filter(|admin| admin.as_str() != leaver && is_member(group, admin))
        .min()
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn group() -> Group {
        Group {
            id: Uuid::now_v7(),
            name: "test group".to_string(),
            members: vec![
                "owner".to_string(),
                "admin".to_string(),
                "member".to_string(),
            ],
            admins: vec!["admin".to_string()],
            owner_id: Some("owner".to_string()),
            is_channel: false,
        }
    }

    fn record() -> GroupRecord {
        GroupRecord {
            id: Uuid::now_v7().to_string(),
            name: "test group".to_string(),
            members: vec![
                "owner".to_string(),
                "admin".to_string(),
                "member".to_string(),
            ],
            admins: vec!["admin".to_string()],
            owner_id: Some("owner".to_string()),
            is_channel: false,
            created_millis: 0,
        }
    }

    #[test]
    fn role_of_distinguishes_owner_admin_member_and_outsider() {
        let g = group();
        assert_eq!(role_of(&g, "owner"), Some(Role::Owner));
        assert_eq!(role_of(&g, "admin"), Some(Role::Admin));
        assert_eq!(role_of(&g, "member"), Some(Role::Member));
        assert_eq!(role_of(&g, "outsider"), None);
    }

    #[test]
    fn ownerless_group_oldest_admin_acts_as_owner() {
        let mut g = group();
        g.owner_id = None;
        assert_eq!(effective_owner(&g), Some("admin"));
        assert_eq!(role_of(&g, "admin"), Some(Role::Owner));
        assert_eq!(role_of(&g, "owner"), Some(Role::Member));
    }

    #[test]
    fn ownerless_group_with_no_admins_has_no_owner() {
        let mut g = group();
        g.owner_id = None;
        g.admins.clear();
        assert_eq!(effective_owner(&g), None);
        assert_eq!(role_of(&g, "member"), Some(Role::Member));
    }

    #[test]
    fn ownerless_group_oldest_admin_can_promote() {
        let mut g = group();
        g.owner_id = None;
        promote(&mut g, "admin", "member").unwrap();
        assert!(g.admins.contains(&"member".to_string()));
    }

    #[test]
    fn owner_can_promote_member_to_admin() {
        let mut g = group();
        promote(&mut g, "owner", "member").unwrap();
        assert_eq!(role_of(&g, "member"), Some(Role::Admin));
    }

    #[test]
    fn promote_rejects_non_owner_non_member_and_existing_admin() {
        let mut g = group();
        assert!(promote(&mut g, "admin", "member").is_err());
        assert!(promote(&mut g, "member", "member").is_err());
        assert!(promote(&mut g, "owner", "outsider").is_err());
        assert!(promote(&mut g, "owner", "admin").is_err());
        assert!(promote(&mut g, "owner", "owner").is_err());
        assert_eq!(g.admins, vec!["admin".to_string()]);
    }

    #[test]
    fn owner_can_demote_admin() {
        let mut g = group();
        demote(&mut g, "owner", "admin").unwrap();
        assert_eq!(role_of(&g, "admin"), Some(Role::Member));
        assert!(!g.admins.contains(&"admin".to_string()));
    }

    #[test]
    fn demote_rejects_non_owner_owner_and_non_admin() {
        let mut g = group();
        assert!(demote(&mut g, "admin", "admin").is_err());
        assert!(demote(&mut g, "owner", "owner").is_err());
        assert!(demote(&mut g, "owner", "member").is_err());
        assert_eq!(g.admins, vec!["admin".to_string()]);
    }

    #[test]
    fn transfer_ownership_moves_owner_and_keeps_old_owner_admin() {
        let mut g = group();
        transfer_ownership(&mut g, "owner", "admin").unwrap();
        assert_eq!(g.owner_id.as_deref(), Some("admin"));
        assert_eq!(role_of(&g, "admin"), Some(Role::Owner));
        assert_eq!(role_of(&g, "owner"), Some(Role::Admin));
        assert!(g.admins.contains(&"owner".to_string()));
        assert!(g.admins.contains(&"admin".to_string()));
    }

    #[test]
    fn transfer_ownership_to_plain_member_makes_them_admin_too() {
        let mut g = group();
        transfer_ownership(&mut g, "owner", "member").unwrap();
        assert_eq!(g.owner_id.as_deref(), Some("member"));
        assert!(g.admins.contains(&"member".to_string()));
        assert!(g.admins.contains(&"owner".to_string()));
    }

    #[test]
    fn transfer_ownership_rejects_non_owner_and_non_member() {
        let mut g = group();
        assert!(transfer_ownership(&mut g, "admin", "member").is_err());
        assert!(transfer_ownership(&mut g, "owner", "outsider").is_err());
        assert_eq!(g.owner_id.as_deref(), Some("owner"));
    }

    #[test]
    fn transfer_ownership_to_self_is_a_noop() {
        let mut g = group();
        transfer_ownership(&mut g, "owner", "owner").unwrap();
        assert_eq!(g.owner_id.as_deref(), Some("owner"));
        assert_eq!(g.admins, vec!["admin".to_string()]);
    }

    #[test]
    fn can_post_group_all_members_channel_admins_only() {
        let g = group();
        assert!(can_post(&g, "owner"));
        assert!(can_post(&g, "admin"));
        assert!(can_post(&g, "member"));
        assert!(!can_post(&g, "outsider"));
        let mut channel = g.clone();
        channel.is_channel = true;
        assert!(can_post(&channel, "owner"));
        assert!(can_post(&channel, "admin"));
        assert!(!can_post(&channel, "member"));
        assert!(!can_post(&channel, "outsider"));
        assert!(check_can_post(&channel, "member").is_err());
        assert!(check_can_post(&channel, "admin").is_ok());
        assert!(check_can_post(&g, "outsider").is_err());
    }

    #[test]
    fn can_add_member_owner_and_admin_only() {
        let g = group();
        assert!(can_add_member(&g, "owner"));
        assert!(can_add_member(&g, "admin"));
        assert!(!can_add_member(&g, "member"));
        assert!(!can_add_member(&g, "outsider"));
    }

    #[test]
    fn can_remove_member_rules() {
        let g = group();
        // Owner can remove an admin or a plain member, never themself.
        assert!(can_remove_member(&g, "owner", "admin"));
        assert!(can_remove_member(&g, "owner", "member"));
        assert!(!can_remove_member(&g, "owner", "owner"));
        // Admins can remove plain members only.
        assert!(can_remove_member(&g, "admin", "member"));
        assert!(!can_remove_member(&g, "admin", "admin"));
        assert!(!can_remove_member(&g, "admin", "owner"));
        // Plain members and outsiders can remove nobody.
        assert!(!can_remove_member(&g, "member", "member"));
        assert!(!can_remove_member(&g, "outsider", "member"));
        assert!(!can_remove_member(&g, "member", "outsider"));
    }

    #[test]
    fn apply_add_and_remove_member_enforce_rules_and_update_lists() {
        let mut g = group();
        assert!(apply_add_member(&mut g, "member", "newbie").is_err());
        apply_add_member(&mut g, "admin", "newbie").unwrap();
        assert!(g.members.contains(&"newbie".to_string()));
        assert!(apply_add_member(&mut g, "admin", "newbie").is_err());
        apply_remove_member(&mut g, "admin", "newbie").unwrap();
        assert!(!g.members.contains(&"newbie".to_string()));
        // Admin cannot remove another admin; owner can, and the
        // removed admin loses both membership and the admin role.
        assert!(apply_remove_member(&mut g, "admin", "admin").is_err());
        apply_remove_member(&mut g, "owner", "admin").unwrap();
        assert!(!g.members.contains(&"admin".to_string()));
        assert!(!g.admins.contains(&"admin".to_string()));
        // Owner cannot remove themself.
        assert!(apply_remove_member(&mut g, "owner", "owner").is_err());
    }

    #[test]
    fn rules_work_identically_on_group_record() {
        let mut r = record();
        assert_eq!(role_of(&r, "owner"), Some(Role::Owner));
        assert!(can_post(&r, "member"));
        promote(&mut r, "owner", "member").unwrap();
        assert_eq!(role_of(&r, "member"), Some(Role::Admin));
        transfer_ownership(&mut r, "owner", "member").unwrap();
        assert_eq!(r.owner_id.as_deref(), Some("member"));
        assert!(apply_remove_member(&mut r, "member", "owner").is_ok());
        assert!(!r.members.contains(&"owner".to_string()));
    }

    #[test]
    fn leave_rules_owner_guard_and_rotator() {
        let mut g = group();
        assert!(can_leave(&g, "member"));
        assert!(can_leave(&g, "admin"));
        assert!(
            !can_leave(&g, "owner"),
            "owner blocked while members remain"
        );
        assert!(!can_leave(&g, "outsider"));
        assert!(apply_leave(&mut g, "owner").is_err());
        assert!(apply_leave(&mut g, "outsider").is_err());
        // Rotator: owner normally, smallest admin when owner leaves.
        assert_eq!(leave_rotator(&g, "member").as_deref(), Some("owner"));
        assert_eq!(leave_rotator(&g, "admin").as_deref(), Some("owner"));
        apply_leave(&mut g, "admin").unwrap();
        assert!(!is_member(&g, "admin"));
        assert!(g.admins.is_empty(), "leaving admin loses admin role");
        apply_leave(&mut g, "member").unwrap();
        // Sole owner may leave; group dissolves.
        assert!(can_leave(&g, "owner"));
        assert_eq!(leave_rotator(&g, "owner"), None);
        apply_leave(&mut g, "owner").unwrap();
        assert!(g.members.is_empty() && g.owner_id.is_none());
    }

    #[test]
    fn ghost_owner_or_admin_without_membership_has_no_role() {
        let mut g = group();
        g.members
            .retain(|member| member != "owner" && member != "admin");
        assert_eq!(role_of(&g, "owner"), None);
        assert_eq!(role_of(&g, "admin"), None);
        assert!(!can_post(&g, "owner"));
        assert!(!can_add_member(&g, "admin"));
        assert!(promote(&mut g, "owner", "member").is_err());
        assert!(apply_remove_member(&mut g, "owner", "member").is_err());
        assert_eq!(effective_owner(&g), None);
        // Duplicated sole owner can still leave/dissolve.
        let mut sole = group();
        sole.members = vec!["owner".to_string(), "owner".to_string()];
        sole.admins.clear();
        assert!(can_leave(&sole, "owner"));
        apply_leave(&mut sole, "owner").unwrap();
        assert!(sole.members.is_empty() && sole.owner_id.is_none());
    }

    #[test]
    fn readding_ghost_admin_or_owner_does_not_resurrect_powers() {
        // Stale/forged roster: mallory is named admin and
        // owner but is not a member. Re-adding her (by the
        // real admin) must land her as a plain member.
        let mut g = group();
        g.owner_id = Some("mallory".to_string());
        g.admins = vec!["admin".to_string(), "mallory".to_string()];
        assert_eq!(role_of(&g, "mallory"), None);
        apply_add_member(&mut g, "admin", "mallory").unwrap();
        assert_eq!(role_of(&g, "mallory"), Some(Role::Member));
        assert!(!g.admins.contains(&"mallory".to_string()));
        assert_eq!(g.owner_id, None);
        // Empty-id ghost owner/admin entries neither hold
        // powers nor block the oldest-admin fallback, and a
        // ghost member entry does not strand a sole owner.
        let mut g = group();
        g.members = vec!["owner".to_string(), String::new()];
        g.admins = vec![String::new()];
        g.owner_id = Some(String::new());
        assert_eq!(effective_owner(&g), None);
        g.admins = vec!["owner".to_string()];
        assert_eq!(effective_owner(&g), Some("owner"));
        assert!(can_leave(&g, "owner"));
        apply_leave(&mut g, "owner").unwrap();
        assert_eq!(g.owner_id, None);
    }

    #[test]
    fn leave_rotator_falls_back_to_smallest_admin() {
        let mut g = group();
        g.owner_id = None;
        g.admins = vec!["zeta".to_string(), "admin".to_string()];
        g.members.push("zeta".to_string());
        // Effective owner is first admin; when they leave the
        // smallest remaining admin rotates.
        assert_eq!(leave_rotator(&g, "zeta").as_deref(), Some("admin"));
        g.admins.clear();
        assert_eq!(leave_rotator(&g, "member"), None);
    }
}
