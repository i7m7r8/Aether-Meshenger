//! Seen / delivered times for messages AND media (Telegram-style).
//!
//! Drop-in target: `crates/aether-messaging/src/seen.rs`
//! (`pub mod seen;` in `aether-messaging/src/lib.rs`).
//! Std-only on purpose: compiles/tests standalone (`rustc --test`);
//! add `#[derive(Serialize, Deserialize)]` at integration if persisted
//! as JSON (the store already JSON-encodes records).
//!
//! Why this exists: today `Receipt { created_millis }` is sent
//! (app `lib.rs` read-receipt site) but `MessagingSession::mark_status`
//! keeps only the status string — `MessageRecord` has no
//! delivered/read timestamp, no per-member seen list, and media
//! (image/video/voice/file/gif/sticker) gets no distinct seen time.
//! This module is the missing state + rules; wiring is 4 small hooks:
//! 1. Store: add `delivered_millis/read_millis: Option<u64>` +
//!    `seen_by_json: Option<String>` (serde-default) to `MessageRecord`,
//!    OR keep a side table keyed by message id holding `SeenState`.
//!    Side table is safer (no record migration for old rows).
//! 2. Send side: on receipt frame, `apply_receipt(..)` instead of
//!    status-only `mark_status`; persist returned state.
//! 3. Receive side: when a conversation is opened / media is viewed,
//!    emit receipts for every unseen incoming message (text + media
//!    kinds alike — `is_media_kind`), respecting `read_receipts`
//!    setting exactly as the current single-message path does.
//!    Group/channel: fan the receipt out to the message sender only
//!    (not every member) — sender aggregates `seen_by`.
//! 4. UI: `summary()` -> "Seen 14:32" / "Seen by 3 · last 14:32";
//!    message-info sheet lists `seen_by` sorted by time.
//!
//! Honesty rules: a seen time is the *peer's* clock
//! (`receipt.created_millis`), clamped to not precede `sent_millis`
//! and not be >5 min in our future (clock-skew guard); never invent
//! a time for a status-only legacy receipt (`created_millis == 0`).

use std::collections::BTreeMap;

/// Max accepted peer-clock lead over our clock (5 minutes).
pub const MAX_CLOCK_SKEW_MILLIS: u64 = 5 * 60 * 1_000;

/// Receipt status, mirroring `types::DeliveryStatus` (subset that
/// carries a time worth showing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeenStatus {
    Delivered,
    Read,
}

/// One peer's seen record for one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSeen {
    pub peer_id: String,
    pub delivered_millis: Option<u64>,
    pub read_millis: Option<u64>,
}

/// Aggregated seen state for one outgoing message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeenState {
    pub message_id: String,
    pub sent_millis: u64,
    /// peer_id -> record. BTreeMap = deterministic UI/test order.
    pub by_peer: BTreeMap<String, PeerSeen>,
}

impl SeenState {
    pub fn new(message_id: impl Into<String>, sent_millis: u64) -> Self {
        Self {
            message_id: message_id.into(),
            sent_millis,
            by_peer: BTreeMap::new(),
        }
    }

    /// Apply one receipt. Returns true if state changed.
    /// Monotonic: read implies delivered; times never move backwards;
    /// a later duplicate receipt never overwrites an earlier time.
    pub fn apply_receipt(
        &mut self,
        peer_id: &str,
        status: SeenStatus,
        receipt_millis: u64,
        now_millis: u64,
    ) -> bool {
        if peer_id.is_empty() || receipt_millis == 0 {
            return false; // legacy/status-only receipt: no honest time
        }
        let t = receipt_millis
            .max(self.sent_millis)
            .min(now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS));
        let entry = self
            .by_peer
            .entry(peer_id.to_string())
            .or_insert_with(|| PeerSeen {
                peer_id: peer_id.to_string(),
                delivered_millis: None,
                read_millis: None,
            });
        let mut changed = false;
        if entry.delivered_millis.is_none() {
            entry.delivered_millis = Some(t);
            changed = true;
        }
        if status == SeenStatus::Read && entry.read_millis.is_none() {
            entry.read_millis = Some(t.max(entry.delivered_millis.unwrap_or(t)));
            changed = true;
        }
        changed
    }

    pub fn delivered_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.delivered_millis.is_some())
            .count()
    }
    pub fn read_count(&self) -> usize {
        self.by_peer
            .values()
            .filter(|p| p.read_millis.is_some())
            .count()
    }
    /// Earliest read time (1:1 "Seen HH:MM" value).
    pub fn first_read_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.read_millis).min()
    }
    pub fn last_read_millis(&self) -> Option<u64> {
        self.by_peer.values().filter_map(|p| p.read_millis).max()
    }
    /// Readers sorted by read time, then peer id (message-info sheet).
    pub fn readers_by_time(&self) -> Vec<&PeerSeen> {
        let mut v: Vec<&PeerSeen> = self
            .by_peer
            .values()
            .filter(|p| p.read_millis.is_some())
            .collect();
        v.sort_by_key(|p| (p.read_millis.unwrap_or(u64::MAX), p.peer_id.clone()));
        v
    }
    /// True when every expected recipient has read it (group ticks).
    pub fn read_by_all(&self, expected_recipients: usize) -> bool {
        expected_recipients > 0 && self.read_count() >= expected_recipients
    }
}

/// Media kinds that must get their own seen time, same as text.
/// Matches `MessageRecord.kind` strings in aether-store.
pub fn is_media_kind(kind: &str) -> bool {
    matches!(
        kind,
        "image" | "video" | "voice" | "video_note" | "file" | "gif" | "sticker"
    )
}

/// Should opening/viewing this incoming message emit a read receipt?
/// `already_read` prevents receipt spam on every re-open.
pub fn should_send_read_receipt(
    read_receipts_enabled: bool,
    is_own_message: bool,
    already_read: bool,
    kind: &str,
) -> bool {
    read_receipts_enabled
        && !is_own_message
        && !already_read
        && kind != "deleted"
        && kind != "system"
}

/// "Seen 14:32" / "Seen by 3" / "Delivered 14:32" / "" summary.
/// `format_hhmm` is injected so this stays locale/timezone-free;
/// app passes its existing local-time formatter (BN digits there).
pub fn summary(state: &SeenState, format_hhmm: impl Fn(u64) -> String) -> String {
    match (state.read_count(), state.first_read_millis()) {
        (1, Some(t)) => format!("Seen {}", format_hhmm(t)),
        (n, Some(t)) if n > 1 => {
            format!("Seen by {n} · first {}", format_hhmm(t))
        }
        _ => match state
            .by_peer
            .values()
            .filter_map(|p| p.delivered_millis)
            .min()
        {
            Some(t) => format!("Delivered {}", format_hhmm(t)),
            None => String::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_implies_delivered_and_is_monotonic() {
        let mut s = SeenState::new("m1", 1_000);
        assert!(s.apply_receipt("bob", SeenStatus::Read, 2_000, 3_000));
        assert_eq!(s.first_read_millis(), Some(2_000));
        // Duplicate/later receipt must not move the time.
        assert!(!s.apply_receipt("bob", SeenStatus::Read, 2_500, 3_000));
        assert_eq!(s.first_read_millis(), Some(2_000));
    }

    #[test]
    fn legacy_zero_time_and_skew_are_not_invented() {
        let mut s = SeenState::new("m1", 1_000);
        assert!(!s.apply_receipt("bob", SeenStatus::Read, 0, 3_000));
        assert_eq!(s.read_count(), 0);
        // Peer clock 1h ahead: clamped to now + 5min.
        s.apply_receipt("bob", SeenStatus::Delivered, 3_000 + 3_600_000, 3_000);
        assert_eq!(
            s.by_peer["bob"].delivered_millis,
            Some(3_000 + MAX_CLOCK_SKEW_MILLIS)
        );
    }

    #[test]
    fn group_seen_by_all_and_media_kinds() {
        let mut s = SeenState::new("m1", 0);
        for (peer, t) in [("a", 300), ("b", 100), ("c", 200)] {
            s.apply_receipt(peer, SeenStatus::Read, t, 1_000);
        }
        assert!(s.read_by_all(3));
        assert_eq!(s.readers_by_time()[0].peer_id, "b");
        assert!(is_media_kind("video") && is_media_kind("voice"));
        assert!(!is_media_kind("text"));
        assert!(should_send_read_receipt(true, false, false, "image"));
        assert!(!should_send_read_receipt(true, false, true, "image"));
        assert!(!should_send_read_receipt(false, false, false, "text"));
    }
}
