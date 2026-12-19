//! Per-message route hop records: what this device actually
//! tried for one message, in order, with real times.
//!
//! Innovation (core + UI): the delivery planner learns
//! aggregate per-peer route health, and the message-journey
//! sheet shows recorded receipt events — but neither could
//! answer "what path did *this* message take?" A direct flush
//! that timed out, a relay bind that was rejected, a custody
//! deposit a carrier accepted three hours later: all of that
//! happened and none of it was kept per message. This book
//! keeps it, so the journey sheet can show the real hop
//! history instead of only the route that would be tried now.
//!
//! Honesty and privacy rules, enforced by construction:
//! - A hop is recorded only where the attempt really ended
//!   (direct flush result, relay `Bound`/reject/timeout,
//!   custody deposit created / carrier receipt verified /
//!   deposit expired, a media chunk transfer finishing,
//!   one group member's fan-out copy being sent / queued /
//!   failing, or an edit / delete / reaction frame's
//!   fan-out copy reaching — or failing to reach — one
//!   peer). Nothing is inferred after the fact. Media,
//!   group and edit/delete/reaction hops carry a
//!   [`HopScope`] so the journey can tell "the file
//!   transfer failed" from "one member's copy is still
//!   queued" from "the delete frame never reached Bob"
//!   instead of one vague direct hop. Edit and delete
//!   frames are best-effort with no retry queue, so their
//!   undeliverable copies record `Failed`, never a
//!   `Queued` that would imply a later flush; reactions
//!   do have a pending-delivery queue, so theirs record
//!   the real queued / sent / failed / expired lifecycle.
//! - `CarrierAccepted` is custody acceptance, never delivery;
//!   `RelayBound` is a bound relay session, never delivery.
//!   Delivery still needs the recipient's own receipt.
//! - The book is local-only state for the encrypted store:
//!   it is never transmitted, so a carrier or relay learns
//!   nothing from it. Peer ids are kept only so the owner can
//!   see who carried their mail.
//! - Bounded: at most [`MAX_HOPS_PER_MESSAGE`] hops per
//!   message (earlier ones are counted in `dropped_earlier`,
//!   never silently vanished), at most
//!   [`MAX_TRACKED_MESSAGES`] messages, and records older
//!   than [`HOP_RETENTION_MILLIS`] are pruned on write.
//!   [`RouteHopBook::forget`] drops a message's record when
//!   the message itself is gone from this device
//!   (disappearing expiry, delete-for-me). A
//!   delete-for-everyone tombstone keeps its record: the
//!   body is wiped, and the delete fan-out hops are the
//!   only evidence of who received the delete.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::delivery_planner::RouteKind;

/// Most hops kept for one message; earlier attempts are
/// counted in [`MessageHops::dropped_earlier`].
pub const MAX_HOPS_PER_MESSAGE: usize = 32;
/// Most messages with a hop record; the least recently
/// active records are evicted first.
pub const MAX_TRACKED_MESSAGES: usize = 500;
/// Hop records are pruned this long after their last hop.
pub const HOP_RETENTION_MILLIS: u64 = 90 * 24 * 60 * 60 * 1_000;
/// Identical consecutive hops closer than this collapse into
/// one, so a double-recorded outcome is not two attempts.
const DEDUPE_WINDOW_MILLIS: u64 = 2_000;

/// How one route attempt for a message ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopOutcome {
    /// Direct flush: the frame was handed to the peer's
    /// address successfully. Not a delivery receipt.
    Sent,
    /// Relay session bound and the held frame handed to the
    /// relay. Not a delivery receipt.
    RelayBound,
    /// The attempt failed (dial error, relay reject/close).
    Failed,
    /// The attempt timed out (direct flush, relay bind).
    TimedOut,
    /// A sealed custody copy was created and is waiting for
    /// a carrier peer.
    Deposited,
    /// A carrier's verified receipt: custody accepted.
    /// Never presented as delivery.
    CarrierAccepted,
    /// A custody deposit expired before any carrier took it.
    Expired,
    /// No dial was possible (no address, bulk deferral): the
    /// copy was queued for a later flush. Never delivery.
    Queued,
}

/// What one hop was carrying. Older records have no scope
/// field and read back as [`HopScope::Message`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopScope {
    /// The message envelope itself (1:1 flush, relay,
    /// custody).
    #[default]
    Message,
    /// A media chunk transfer (header + chunks) for the
    /// message's attachment.
    Media,
    /// One group/channel member's fan-out copy; the hop's
    /// peer is that member.
    GroupMember,
    /// An edit frame's fan-out copy; the hop's peer is the
    /// 1:1 peer, group member or linked device it was
    /// aimed at.
    Edit,
    /// A delete-for-everyone frame's fan-out copy; the
    /// hop's peer is who it was aimed at. Kept on the
    /// tombstone's record so the journey can still answer
    /// "who actually got the delete?".
    Delete,
    /// A reaction frame's delivery attempt; the hop's peer
    /// is who the reaction was aimed at.
    Reaction,
}

impl HopScope {
    // `&self` is required by serde's `skip_serializing_if`.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_message(&self) -> bool {
        matches!(self, Self::Message)
    }
}

/// One recorded route attempt for one message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteHop {
    /// Route that was tried.
    pub route: RouteKind,
    /// How the attempt ended.
    pub outcome: HopOutcome,
    /// What the attempt was carrying (envelope, media
    /// transfer, or one group member's copy).
    #[serde(default, skip_serializing_if = "HopScope::is_message")]
    pub scope: HopScope,
    /// Peer the attempt was aimed at (recipient for
    /// direct/relay, carrier for a custody receipt), when
    /// known. Local-only, never transmitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// When the attempt ended, epoch millis (this device's
    /// clock).
    pub at_millis: u64,
    /// Measured attempt duration, when the caller measured
    /// one (flush latency, deposit-to-receipt, bind time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_millis: Option<u64>,
}

/// All recorded hops for one message, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageHops {
    /// Kept hops, oldest first, at most
    /// [`MAX_HOPS_PER_MESSAGE`].
    pub hops: Vec<RouteHop>,
    /// Earlier hops dropped by the per-message cap. The UI
    /// says so instead of pretending the list is complete.
    #[serde(default)]
    pub dropped_earlier: u32,
}

impl MessageHops {
    /// Time of the most recent hop, if any.
    #[must_use]
    pub fn last_at_millis(&self) -> Option<u64> {
        self.hops.last().map(|hop| hop.at_millis)
    }
}

/// The whole per-message hop book, persisted by the app in
/// its encrypted store.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RouteHopBook {
    /// Message id -> its hop record.
    pub by_message: BTreeMap<String, MessageHops>,
}

impl RouteHopBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one finished route attempt for `message_id`.
    /// Returns `false` when the hop collapsed into an
    /// identical consecutive hop inside the dedupe window.
    pub fn record(&mut self, message_id: &str, hop: RouteHop) -> bool {
        let now = hop.at_millis;
        let entry = self.by_message.entry(message_id.to_string()).or_default();
        if let Some(last) = entry.hops.last()
            && last.route == hop.route
            && last.outcome == hop.outcome
            && last.scope == hop.scope
            && last.peer_id == hop.peer_id
            && now.saturating_sub(last.at_millis) <= DEDUPE_WINDOW_MILLIS
        {
            return false;
        }
        entry.hops.push(hop);
        while entry.hops.len() > MAX_HOPS_PER_MESSAGE {
            entry.hops.remove(0);
            entry.dropped_earlier = entry.dropped_earlier.saturating_add(1);
        }
        self.prune(now);
        true
    }

    /// Hop record for one message, if any was kept.
    #[must_use]
    pub fn get(&self, message_id: &str) -> Option<&MessageHops> {
        self.by_message.get(message_id)
    }

    /// Drop a message's record (message deleted). Returns
    /// whether a record existed.
    pub fn forget(&mut self, message_id: &str) -> bool {
        self.by_message.remove(message_id).is_some()
    }

    /// Number of messages with a hop record.
    #[must_use]
    pub fn tracked_messages(&self) -> usize {
        self.by_message.len()
    }

    /// Prune records past retention, then evict the least
    /// recently active beyond the message cap.
    fn prune(&mut self, now_millis: u64) {
        self.by_message.retain(|_, record| {
            record
                .last_at_millis()
                .is_some_and(|last| now_millis.saturating_sub(last) <= HOP_RETENTION_MILLIS)
        });
        while self.by_message.len() > MAX_TRACKED_MESSAGES {
            let Some(oldest) = self
                .by_message
                .iter()
                .min_by_key(|(_, record)| record.last_at_millis().unwrap_or(0))
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.by_message.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(route: RouteKind, outcome: HopOutcome, at_millis: u64) -> RouteHop {
        RouteHop {
            route,
            outcome,
            scope: HopScope::Message,
            peer_id: Some("peer-a".to_string()),
            at_millis,
            latency_millis: Some(120),
        }
    }

    #[test]
    fn hops_keep_order_and_dedupe_identical_repeats() {
        let mut book = RouteHopBook::new();
        assert!(book.record("m1", hop(RouteKind::Direct, HopOutcome::TimedOut, 1_000)));
        // Same outcome 500 ms later: one attempt, not two.
        assert!(!book.record("m1", hop(RouteKind::Direct, HopOutcome::TimedOut, 1_500)));
        // Same outcome after the window: a real retry.
        assert!(book.record("m1", hop(RouteKind::Direct, HopOutcome::TimedOut, 60_000)));
        assert!(book.record("m1", hop(RouteKind::Custody, HopOutcome::Deposited, 61_000)));
        let record = book.get("m1").expect("recorded");
        assert_eq!(record.hops.len(), 3);
        assert_eq!(record.hops[2].outcome, HopOutcome::Deposited);
        assert_eq!(record.dropped_earlier, 0);
    }

    #[test]
    fn per_message_cap_counts_dropped_earlier() {
        let mut book = RouteHopBook::new();
        for i in 0..(MAX_HOPS_PER_MESSAGE + 5) {
            let at = u64::try_from(i).expect("small") * 10_000;
            assert!(book.record("m1", hop(RouteKind::Direct, HopOutcome::Failed, at)));
        }
        let record = book.get("m1").expect("recorded");
        assert_eq!(record.hops.len(), MAX_HOPS_PER_MESSAGE);
        assert_eq!(record.dropped_earlier, 5);
    }

    #[test]
    fn retention_and_message_cap_evict_oldest() {
        let mut book = RouteHopBook::new();
        book.record("old", hop(RouteKind::Direct, HopOutcome::Sent, 1_000));
        // A hop past the retention window prunes the old one.
        book.record(
            "new",
            hop(
                RouteKind::Direct,
                HopOutcome::Sent,
                1_000 + HOP_RETENTION_MILLIS + 1,
            ),
        );
        assert!(book.get("old").is_none());
        assert!(book.get("new").is_some());

        let mut book = RouteHopBook::new();
        for i in 0..(MAX_TRACKED_MESSAGES + 3) {
            let at = 1_000_000 + u64::try_from(i).expect("small") * 10_000;
            book.record(
                &format!("m{i}"),
                hop(RouteKind::Direct, HopOutcome::Sent, at),
            );
        }
        assert_eq!(book.tracked_messages(), MAX_TRACKED_MESSAGES);
        assert!(book.get("m0").is_none());
        assert!(
            book.get(&format!("m{}", MAX_TRACKED_MESSAGES + 2))
                .is_some()
        );
    }

    #[test]
    fn forget_and_serde_round_trip() {
        let mut book = RouteHopBook::new();
        book.record("m1", hop(RouteKind::Relay, HopOutcome::Failed, 5_000));
        let json = serde_json::to_string(&book).expect("serialise");
        let back: RouteHopBook = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back.get("m1"), book.get("m1"));
        assert!(book.forget("m1"));
        assert!(!book.forget("m1"));
        assert!(book.get("m1").is_none());
    }
    #[test]
    fn media_and_group_scopes_do_not_collapse_into_message_hops() {
        let mut book = RouteHopBook::new();
        let mut media = hop(RouteKind::Direct, HopOutcome::Failed, 1_000);
        media.scope = HopScope::Media;
        let mut group = hop(RouteKind::Direct, HopOutcome::Failed, 1_100);
        group.scope = HopScope::GroupMember;
        assert!(book.record("m1", hop(RouteKind::Direct, HopOutcome::Failed, 900)));
        // Same route/outcome/peer inside the dedupe window,
        // but different scopes are different attempts.
        assert!(book.record("m1", media));
        assert!(book.record("m1", group));
        let record = book.get("m1").expect("recorded");
        assert_eq!(record.hops.len(), 3);
        assert_eq!(record.hops[1].scope, HopScope::Media);
        assert_eq!(record.hops[2].scope, HopScope::GroupMember);
    }

    #[test]
    fn edit_delete_reaction_scopes_are_distinct_attempts() {
        let mut book = RouteHopBook::new();
        // Same route/outcome/peer inside the dedupe window:
        // an edit, a delete and a reaction to the same peer
        // are three different fan-outs, never one collapsed
        // hop.
        for (scope, at) in [
            (HopScope::Edit, 1_000),
            (HopScope::Delete, 1_100),
            (HopScope::Reaction, 1_200),
        ] {
            let mut scoped = hop(RouteKind::Direct, HopOutcome::Sent, at);
            scoped.scope = scope;
            assert!(book.record("m1", scoped));
        }
        let record = book.get("m1").expect("recorded");
        assert_eq!(record.hops.len(), 3);
        // Scope names are stable on disk; a rename would
        // silently orphan every stored record.
        let json = serde_json::to_string(&book).expect("serialise");
        assert!(json.contains("\"scope\":\"edit\""));
        assert!(json.contains("\"scope\":\"delete\""));
        assert!(json.contains("\"scope\":\"reaction\""));
        let back: RouteHopBook = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back.get("m1"), book.get("m1"));
    }

    #[test]
    fn pre_scope_records_read_back_as_message_scope() {
        let json = r#"{"by_message":{"m1":{"hops":[{"route":"direct","outcome":"sent","peer_id":"peer-a","at_millis":1000,"latency_millis":12}],"dropped_earlier":0}}}"#;
        let book: RouteHopBook = serde_json::from_str(json).expect("legacy record");
        let record = book.get("m1").expect("recorded");
        assert_eq!(record.hops[0].scope, HopScope::Message);
        // Message scope stays off the wire, so old readers
        // and new writers agree byte-for-byte on old hops.
        let back = serde_json::to_string(&book).expect("serialise");
        assert!(!back.contains("scope"));
    }
}
