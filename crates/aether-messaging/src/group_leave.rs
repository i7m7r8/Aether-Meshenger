//! Group leave wire frame: a member tells the remaining
//! members they left, over each recipient's 1:1 ratchet
//! (sealed like every custom frame, so the leaver is
//! authenticated by the envelope, not by the payload).
//!
//! Rules live in [`crate::roles`]: any member may leave
//! except the owner while members remain (transfer ownership
//! first). Receivers re-check membership and the owner guard
//! against their own roster — a forged or stale frame from a
//! non-member, or an owner trying to strand the group,
//! changes nothing. Exactly one remaining member (the
//! deterministic [`crate::roles::leave_rotator`]) rotates
//! the group key so the leaver cannot read later messages;
//! everyone else only drops the leaver from their roster.
//!
//! Channels use their own `channel_leave` frame
//! ([`crate::channels_v2`]); this frame is for plain groups.
//!
//! Both leave frames also ride the public DHT mailbox
//! ([`leave_mailbox_payload`]): a member/admin who is
//! offline at leave time fetches the deposit on their next
//! online and runs the exact live gates, so the roster and
//! key rotation no longer wait for some later roster update
//! to heal. The deposit is sealed under the pairwise
//! mailbox secret; storing nodes see ciphertext only.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{MessagingError, Result, envelope::CustomFrame};

/// `CustomFrame.kind`: a group member left.
pub const GROUP_LEAVE_KIND: &str = "group_leave";

/// One group-leave frame (JSON payload of a [`CustomFrame`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupLeaveFrame {
    /// Group (conversation) id string.
    pub group_id: String,
    /// Leaver peer id; must equal the envelope sender.
    pub peer_id: String,
    /// Unix millis of creation.
    pub created_millis: u64,
}

impl GroupLeaveFrame {
    /// Build a leave frame for `group_id` by `peer_id`.
    #[must_use]
    pub fn new(group_id: Uuid, peer_id: String, created_millis: u64) -> Self {
        Self {
            group_id: group_id.to_string(),
            peer_id,
            created_millis,
        }
    }

    /// The group id, when it parses as a UUID.
    #[must_use]
    pub fn group_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.group_id).ok()
    }

    /// Shape check: a real group id and a non-empty leaver.
    /// Membership/owner rules are the receiver's roster
    /// check, not this frame's.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.group_uuid().is_some() && crate::roles::valid_peer_id(&self.peer_id)
    }

    /// Wrap as a [`CustomFrame`] for the session passthrough.
    ///
    /// # Errors
    ///
    /// Returns an error if serialisation fails.
    pub fn to_custom_frame(&self) -> Result<CustomFrame> {
        Ok(CustomFrame {
            kind: GROUP_LEAVE_KIND.to_string(),
            payload_json: serde_json::to_string(self)?,
        })
    }

    /// Parse a [`CustomFrame`]; `Ok(None)` for other kinds.
    ///
    /// # Errors
    ///
    /// Returns an error when a leave kind carries bad JSON or
    /// a malformed shape.
    pub fn from_custom_frame(frame: &CustomFrame) -> Result<Option<Self>> {
        if frame.kind != GROUP_LEAVE_KIND {
            return Ok(None);
        }
        if frame.payload_json.len() > crate::channels_v2::CHANNEL_FRAME_MAX_PAYLOAD_BYTES {
            return Err(MessagingError::Invalid(
                "group leave frame payload too large".into(),
            ));
        }
        let parsed: Self = serde_json::from_str(&frame.payload_json)?;
        if !parsed.is_well_formed() {
            return Err(MessagingError::Invalid(
                "group leave frame is malformed".into(),
            ));
        }
        Ok(Some(parsed))
    }
}

/// Mailbox payload kind leave deposits use.
pub const LEAVE_MAILBOX_KIND: crate::dht_mailbox::MailboxPayloadKind =
    crate::dht_mailbox::MailboxPayloadKind::LeaveFrame;

/// How long a leave deposit stays valid (the mailbox
/// default): a leave is roster news, and a very stale copy
/// fetched after the leaver rejoined must not kick them out
/// again, so deposits expire instead of lingering.
pub const LEAVE_DEPOSIT_TTL_MILLIS: u64 = crate::dht_mailbox::DEFAULT_MAILBOX_TTL_MILLIS;

/// Clock-skew allowance for a fetched leave frame's
/// creation time (a frame dated far in the future is
/// refused by the app ingest, never applied early).
pub const LEAVE_FRAME_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

/// Whether `frame` is a well-formed leave frame (group or
/// channel) safe to deposit/fetch. A channel leave must
/// carry no join secret or other action's fields — this
/// path can never smuggle an invite/join/view frame.
#[must_use]
pub fn is_leave_frame(frame: &CustomFrame) -> bool {
    if frame.kind == GROUP_LEAVE_KIND {
        return matches!(GroupLeaveFrame::from_custom_frame(frame), Ok(Some(_)));
    }
    if frame.kind == crate::channels_v2::CHANNEL_LEAVE_KIND {
        let Ok(Some(parsed)) = crate::channels_v2::ChannelFrame::from_custom_frame(frame) else {
            return false;
        };
        return parsed.action == crate::channels_v2::ChannelAction::Leave
            && Uuid::parse_str(&parsed.channel_id).is_ok()
            && crate::roles::valid_peer_id(&parsed.peer_id)
            && parsed
                .join_secret
                .as_ref()
                .is_none_or(aether_crypto::SecretString::is_empty)
            && parsed.post_id.is_none()
            && parsed.view_count.is_none()
            && parsed.approved.is_none();
    }
    false
}

/// Creation millis of a well-formed leave frame, for the
/// ingest freshness check. `None` for non-leave frames.
#[must_use]
pub fn leave_frame_created_millis(frame: &CustomFrame) -> Option<u64> {
    if frame.kind == GROUP_LEAVE_KIND {
        return GroupLeaveFrame::from_custom_frame(frame)
            .ok()?
            .map(|parsed| parsed.created_millis);
    }
    if frame.kind == crate::channels_v2::CHANNEL_LEAVE_KIND {
        return crate::channels_v2::ChannelFrame::from_custom_frame(frame)
            .ok()?
            .map(|parsed| parsed.created_millis);
    }
    None
}

/// Encode a leave custom frame as a DHT mailbox payload.
/// `None` when the frame is not a well-formed leave frame,
/// so this path can never smuggle other frames.
#[must_use]
pub fn leave_mailbox_payload(frame: &CustomFrame) -> Option<Vec<u8>> {
    if !is_leave_frame(frame) {
        return None;
    }
    serde_json::to_vec(frame).ok()
}

/// Decode a fetched mailbox payload back into the leave
/// custom frame. `None` for malformed bytes or a non-leave
/// kind — never surfaced to the leave handler.
#[must_use]
pub fn parse_leave_mailbox_payload(payload: &[u8]) -> Option<CustomFrame> {
    if payload.len() > crate::channels_v2::CHANNEL_FRAME_MAX_PAYLOAD_BYTES {
        return None;
    }
    let frame: CustomFrame = serde_json::from_slice(payload).ok()?;
    is_leave_frame(&frame).then_some(frame)
}

/// Deposit expiry for a leave created at `created_millis`:
/// creation + [`LEAVE_DEPOSIT_TTL_MILLIS`]. `None` when
/// that instant is already past at `now_millis` (queueing a
/// dead deposit would only burn a manifest slot) or the
/// frame is dated beyond the skew allowance.
#[must_use]
pub fn leave_deposit_expires_millis(created_millis: u64, now_millis: u64) -> Option<u64> {
    if created_millis > now_millis.saturating_add(LEAVE_FRAME_MAX_SKEW_MILLIS) {
        return None;
    }
    let expires = created_millis.saturating_add(LEAVE_DEPOSIT_TTL_MILLIS);
    (expires > now_millis).then_some(expires)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leave_frame_round_trip_and_shape_refusal() {
        let id = Uuid::now_v7();
        let frame = GroupLeaveFrame::new(id, "alice".into(), 42);
        let custom = frame.to_custom_frame().unwrap();
        assert_eq!(custom.kind, GROUP_LEAVE_KIND);
        let parsed = GroupLeaveFrame::from_custom_frame(&custom)
            .unwrap()
            .unwrap();
        assert_eq!(parsed, frame);
        assert_eq!(parsed.group_uuid(), Some(id));

        let other = CustomFrame {
            kind: "typing_action".into(),
            payload_json: "{}".into(),
        };
        assert!(
            GroupLeaveFrame::from_custom_frame(&other)
                .unwrap()
                .is_none()
        );

        for bad in [
            GroupLeaveFrame {
                group_id: "not-a-uuid".into(),
                peer_id: "alice".into(),
                created_millis: 1,
            },
            GroupLeaveFrame {
                group_id: id.to_string(),
                peer_id: String::new(),
                created_millis: 1,
            },
        ] {
            assert!(bad.to_custom_frame().is_ok());
            assert!(
                GroupLeaveFrame::from_custom_frame(&bad.to_custom_frame().unwrap()).is_err(),
                "malformed leave frame must refuse: {bad:?}"
            );
        }
    }

    #[test]
    fn leave_mailbox_payload_round_trip_and_smuggle_refusal() {
        let id = Uuid::now_v7();
        let group = GroupLeaveFrame::new(id, "alice".into(), 1_000)
            .to_custom_frame()
            .unwrap();
        let payload = leave_mailbox_payload(&group).unwrap();
        assert_eq!(parse_leave_mailbox_payload(&payload), Some(group.clone()));
        assert_eq!(leave_frame_created_millis(&group), Some(1_000));
        assert_eq!(
            LEAVE_MAILBOX_KIND,
            crate::dht_mailbox::MailboxPayloadKind::LeaveFrame
        );

        let channel = crate::channels_v2::ChannelFrame::leave(id.to_string(), "alice".into())
            .to_custom_frame()
            .unwrap();
        let payload = leave_mailbox_payload(&channel).unwrap();
        assert_eq!(parse_leave_mailbox_payload(&payload), Some(channel));

        // Other kinds, a leave kind carrying a join secret,
        // and garbage bytes never deposit or surface.
        let other = CustomFrame {
            kind: "typing_action".into(),
            payload_json: "{}".into(),
        };
        assert!(leave_mailbox_payload(&other).is_none());
        let mut smuggled = crate::channels_v2::ChannelFrame::leave(id.to_string(), "alice".into());
        smuggled.join_secret = Some(aether_crypto::SecretString::new("secret".into()));
        assert!(leave_mailbox_payload(&smuggled.to_custom_frame().unwrap()).is_none());
        assert!(parse_leave_mailbox_payload(b"not json").is_none());
        assert!(parse_leave_mailbox_payload(&serde_json::to_vec(&other).unwrap()).is_none());
    }

    #[test]
    fn oversized_leave_payloads_are_refused() {
        let huge = CustomFrame {
            kind: GROUP_LEAVE_KIND.into(),
            payload_json: "x".repeat(crate::channels_v2::CHANNEL_FRAME_MAX_PAYLOAD_BYTES + 1),
        };
        assert!(GroupLeaveFrame::from_custom_frame(&huge).is_err());
        assert!(
            parse_leave_mailbox_payload(&vec![
                b'x';
                crate::channels_v2::CHANNEL_FRAME_MAX_PAYLOAD_BYTES
                    + 1
            ])
            .is_none()
        );
    }

    #[test]
    fn leave_deposit_expiry_bounds_stale_and_future_frames() {
        // Past one full TTL so `now - LEAVE_DEPOSIT_TTL_MILLIS`
        // is a real (non-overflowing) creation instant.
        let now = LEAVE_DEPOSIT_TTL_MILLIS + 10_000_000;
        assert_eq!(
            leave_deposit_expires_millis(now, now),
            Some(now + LEAVE_DEPOSIT_TTL_MILLIS)
        );
        // Already past the deposit life: dead, never queued.
        assert_eq!(
            leave_deposit_expires_millis(now - LEAVE_DEPOSIT_TTL_MILLIS, now),
            None
        );
        // Beyond clock skew: refused, not applied early.
        assert_eq!(
            leave_deposit_expires_millis(now + LEAVE_FRAME_MAX_SKEW_MILLIS + 1, now),
            None
        );
        assert!(leave_deposit_expires_millis(now + LEAVE_FRAME_MAX_SKEW_MILLIS, now).is_some());
    }
}
