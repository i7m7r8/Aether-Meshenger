//! Mute durations for conversations (local-only, no wire frame).
//!
//! `ConversationRecord.muted: bool` (aether-store) can only say
//! muted/not. This module owns the duration state the bool is
//! derived from: a serialisable [`MuteBook`] (conversation id ->
//! [`MuteState`]) the app persists as a JSON side record, plus
//! [`MuteBook::sync_record`] / [`MuteBook::sweep_expired`] to
//! keep the stored bool honest as timed mutes expire. Muting is
//! never sent to peers.

use std::collections::BTreeMap;

use aether_store::records::ConversationRecord;
use serde::{Deserialize, Serialize};

use crate::{MessagingError, Result};

/// One hour in millis.
pub const MUTE_ONE_HOUR_MILLIS: u64 = 60 * 60 * 1_000;
/// Eight hours in millis.
pub const MUTE_EIGHT_HOURS_MILLIS: u64 = 8 * MUTE_ONE_HOUR_MILLIS;
/// Two days in millis.
pub const MUTE_TWO_DAYS_MILLIS: u64 = 48 * MUTE_ONE_HOUR_MILLIS;
/// One day in millis.
pub const MUTE_ONE_DAY_MILLIS: u64 = 24 * MUTE_ONE_HOUR_MILLIS;
/// One week in millis.
pub const MUTE_ONE_WEEK_MILLIS: u64 = 7 * MUTE_ONE_DAY_MILLIS;

/// A mute choice offered in the UI.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MuteDuration {
    /// Mute for 1 hour.
    OneHour,
    /// Mute for 8 hours.
    EightHours,
    /// Mute for 2 days (kept for stored-state compatibility;
    /// the Signal preset row offers 1 day / 1 week instead).
    TwoDays,
    /// Mute for 1 day.
    OneDay,
    /// Mute for 1 week.
    OneWeek,
    /// Mute until manually unmuted.
    Forever,
}

impl MuteDuration {
    /// All presets, in Signal's UI order:
    /// 1 hour / 8 hours / 1 day / 1 week / Always.
    pub const PRESETS: [Self; 5] = [
        Self::OneHour,
        Self::EightHours,
        Self::OneDay,
        Self::OneWeek,
        Self::Forever,
    ];

    /// Stable UI code (`"1h"`, `"8h"`, `"1d"`, `"1w"`,
    /// `"always"`; `"2d"` for the legacy variant).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::OneHour => "1h",
            Self::EightHours => "8h",
            Self::TwoDays => "2d",
            Self::OneDay => "1d",
            Self::OneWeek => "1w",
            Self::Forever => "always",
        }
    }

    /// Parse a [`MuteDuration::code`].
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::PRESETS
            .into_iter()
            .chain([Self::TwoDays])
            .find(|duration| duration.code() == code)
    }

    /// Duration in millis (`None` = forever).
    #[must_use]
    pub fn millis(self) -> Option<u64> {
        match self {
            Self::OneHour => Some(MUTE_ONE_HOUR_MILLIS),
            Self::EightHours => Some(MUTE_EIGHT_HOURS_MILLIS),
            Self::TwoDays => Some(MUTE_TWO_DAYS_MILLIS),
            Self::OneDay => Some(MUTE_ONE_DAY_MILLIS),
            Self::OneWeek => Some(MUTE_ONE_WEEK_MILLIS),
            Self::Forever => None,
        }
    }

    /// Short UI label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OneHour => "1 hour",
            Self::EightHours => "8 hours",
            Self::TwoDays => "2 days",
            Self::OneDay => "1 day",
            Self::OneWeek => "1 week",
            Self::Forever => "Forever",
        }
    }
}

/// Mute state of one conversation.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MuteState {
    /// Not muted.
    #[default]
    Unmuted,
    /// Muted until this Unix millis (exclusive).
    Until(u64),
    /// Muted until manually unmuted.
    Forever,
}

impl MuteState {
    /// State produced by choosing `duration` at `now_millis`.
    #[must_use]
    pub fn from_duration(duration: MuteDuration, now_millis: u64) -> Self {
        match duration.millis() {
            Some(millis) => Self::Until(now_millis.saturating_add(millis)),
            None => Self::Forever,
        }
    }

    /// Whether notifications are suppressed at `now_millis`.
    /// A timed mute expires exactly at its deadline.
    #[must_use]
    pub fn is_muted(self, now_millis: u64) -> bool {
        match self {
            Self::Unmuted => false,
            Self::Until(until) => now_millis < until,
            Self::Forever => true,
        }
    }

    /// Millis left of a timed mute (`None` = unmuted or forever).
    #[must_use]
    pub fn remaining_millis(self, now_millis: u64) -> Option<u64> {
        match self {
            Self::Until(until) if now_millis < until => Some(until - now_millis),
            _ => None,
        }
    }

    /// Collapse an expired timed mute to [`MuteState::Unmuted`].
    /// Returns `true` when the state changed (persist + resync).
    pub fn refresh(&mut self, now_millis: u64) -> bool {
        if matches!(self, Self::Until(until) if now_millis >= *until) {
            *self = Self::Unmuted;
            true
        } else {
            false
        }
    }
}

/// Mute states for all conversations, keyed by conversation id
/// string. Serialisable for app-side persistence.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MuteBook {
    states: BTreeMap<String, MuteState>,
}

impl MuteBook {
    /// Empty book (nothing muted).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Raw stored state for a conversation.
    #[must_use]
    pub fn state(&self, conversation_id: &str) -> MuteState {
        self.states
            .get(conversation_id)
            .copied()
            .unwrap_or_default()
    }

    /// Whether the conversation is muted at `now_millis`.
    #[must_use]
    pub fn is_muted(&self, conversation_id: &str, now_millis: u64) -> bool {
        self.state(conversation_id).is_muted(now_millis)
    }

    /// Whether a new message should notify at `now_millis`.
    #[must_use]
    pub fn should_notify(&self, conversation_id: &str, now_millis: u64) -> bool {
        !self.is_muted(conversation_id, now_millis)
    }

    /// Mute a conversation for `duration` starting now.
    /// Re-muting replaces the previous deadline.
    pub fn mute(&mut self, conversation_id: &str, duration: MuteDuration, now_millis: u64) {
        self.states.insert(
            conversation_id.to_string(),
            MuteState::from_duration(duration, now_millis),
        );
    }

    /// Mute until an explicit deadline (must be in the future).
    ///
    /// # Errors
    ///
    /// Returns an error when `until_millis <= now_millis`.
    pub fn mute_until(
        &mut self,
        conversation_id: &str,
        until_millis: u64,
        now_millis: u64,
    ) -> Result<()> {
        if until_millis <= now_millis {
            return Err(MessagingError::Invalid(
                "mute deadline must be in the future".into(),
            ));
        }
        self.states
            .insert(conversation_id.to_string(), MuteState::Until(until_millis));
        Ok(())
    }

    /// Unmute immediately. Returns whether it was muted.
    pub fn unmute(&mut self, conversation_id: &str, now_millis: u64) -> bool {
        let was = self.is_muted(conversation_id, now_millis);
        self.states.remove(conversation_id);
        was
    }

    /// Toggle between forever-muted and unmuted (legacy bool UI).
    /// Returns the new muted-ness.
    pub fn toggle_forever(&mut self, conversation_id: &str, now_millis: u64) -> bool {
        if self.is_muted(conversation_id, now_millis) {
            self.unmute(conversation_id, now_millis);
            false
        } else {
            self.mute(conversation_id, MuteDuration::Forever, now_millis);
            true
        }
    }

    /// Expire every timed mute whose deadline passed. Returns
    /// the conversation ids that changed, so the caller can
    /// resync their `ConversationRecord.muted` bools.
    pub fn sweep_expired(&mut self, now_millis: u64) -> Vec<String> {
        let mut changed = Vec::new();
        self.states.retain(|id, state| {
            if state.refresh(now_millis) {
                changed.push(id.clone());
                false // drop the now-unmuted entry
            } else {
                true
            }
        });
        changed
    }

    /// Write the derived bool into a stored conversation record.
    /// Returns whether the record changed (caller persists it).
    #[must_use]
    pub fn sync_record(&self, record: &mut ConversationRecord, now_millis: u64) -> bool {
        let muted = self.is_muted(&record.id, now_millis);
        let changed = record.muted != muted;
        record.muted = muted;
        changed
    }

    /// Every stored mute entry (conversation id, state),
    /// including expired timed entries not yet swept.
    /// Linked-device organisation sync captures from this.
    pub fn entries(&self) -> impl Iterator<Item = (&str, MuteState)> {
        self.states.iter().map(|(id, state)| (id.as_str(), *state))
    }

    /// Set one conversation's state directly (linked-device
    /// sync apply; `Unmuted` removes the entry, the sync
    /// book keeps the tombstone).
    pub fn set_state(&mut self, conversation_id: &str, state: MuteState) {
        if state == MuteState::Unmuted {
            self.states.remove(conversation_id);
        } else {
            self.states.insert(conversation_id.to_string(), state);
        }
    }

    /// Adopt a legacy record's bool as a forever mute (migration
    /// from bool-only mutes), unless a state already exists.
    pub fn adopt_legacy_bool(&mut self, record: &ConversationRecord) {
        if record.muted && !self.states.contains_key(&record.id) {
            self.states.insert(record.id.clone(), MuteState::Forever);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, muted: bool) -> ConversationRecord {
        ConversationRecord {
            id: id.to_string(),
            kind: "direct".to_string(),
            title: "chat".to_string(),
            members: vec!["bob".to_string()],
            last_message_millis: 0,
            unread_count: 0,
            muted,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        }
    }

    #[test]
    fn durations_expire_at_deadline_forever_does_not() {
        let mut book = MuteBook::new();
        book.mute("c1", MuteDuration::OneHour, 1_000);
        assert!(book.is_muted("c1", 1_000));
        assert!(book.is_muted("c1", 1_000 + MUTE_ONE_HOUR_MILLIS - 1));
        assert!(!book.is_muted("c1", 1_000 + MUTE_ONE_HOUR_MILLIS));
        assert!(book.should_notify("c1", 1_000 + MUTE_ONE_HOUR_MILLIS));
        assert_eq!(
            book.state("c1").remaining_millis(1_000),
            Some(MUTE_ONE_HOUR_MILLIS)
        );
        book.mute("c2", MuteDuration::Forever, 1_000);
        assert!(book.is_muted("c2", u64::MAX - 1));
        assert_eq!(book.state("c2").remaining_millis(1_000), None);
        // Presets are Signal's 1h / 8h / 1d / 1w / Always.
        assert_eq!(MuteDuration::EightHours.millis(), Some(28_800_000));
        assert_eq!(MuteDuration::TwoDays.millis(), Some(172_800_000));
        assert_eq!(MuteDuration::OneDay.millis(), Some(86_400_000));
        assert_eq!(MuteDuration::OneWeek.millis(), Some(604_800_000));
        assert_eq!(MuteDuration::PRESETS.len(), 5);
        for preset in MuteDuration::PRESETS {
            assert_eq!(MuteDuration::from_code(preset.code()), Some(preset));
        }
        assert_eq!(MuteDuration::from_code("bogus"), None);
    }

    #[test]
    fn sweep_expired_resyncs_record_bool() {
        let mut book = MuteBook::new();
        let mut rec = record("c1", false);
        book.mute("c1", MuteDuration::EightHours, 0);
        assert!(book.sync_record(&mut rec, 0));
        assert!(rec.muted);
        assert!(!book.sync_record(&mut rec, 0), "no change, no rewrite");
        let changed = book.sweep_expired(MUTE_EIGHT_HOURS_MILLIS);
        assert_eq!(changed, vec!["c1".to_string()]);
        assert!(book.sync_record(&mut rec, MUTE_EIGHT_HOURS_MILLIS));
        assert!(!rec.muted, "expired mute clears the stored bool");
        assert_eq!(
            book.sweep_expired(MUTE_EIGHT_HOURS_MILLIS),
            Vec::<String>::new()
        );
    }

    #[test]
    fn unmute_toggle_legacy_and_bad_deadline() {
        let mut book = MuteBook::new();
        assert!(book.mute_until("c1", 500, 1_000).is_err());
        book.mute_until("c1", 2_000, 1_000).unwrap();
        assert!(book.unmute("c1", 1_500));
        assert!(!book.unmute("c1", 1_500));
        assert!(book.toggle_forever("c1", 0));
        assert!(!book.toggle_forever("c1", 0));
        // Legacy bool migrates to forever, existing state wins.
        let legacy = record("c9", true);
        book.adopt_legacy_bool(&legacy);
        assert_eq!(book.state("c9"), MuteState::Forever);
        book.mute("c9", MuteDuration::OneHour, 0);
        book.adopt_legacy_bool(&legacy);
        assert_eq!(book.state("c9"), MuteState::Until(MUTE_ONE_HOUR_MILLIS));
        // Book persists as JSON.
        let json = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<MuteBook>(&json).unwrap(), book);
    }
}
