//! Notification profiles, Signal style. Peers never learn a
//! profile exists; the only wire form is the opt-in
//! own-device sync book at the bottom of this module
//! (ratchet-sealed between linked devices, off by default).
//!
//! A profile silences notifications from every conversation
//! except its allowed exceptions while it is active. A profile
//! becomes active two ways, exactly like Signal:
//!
//! - manually ("turn on now"), optionally for a bounded time,
//!   otherwise until turned off, and
//! - on a weekly schedule (days + start/end local time,
//!   overnight windows included — 22:00–07:00 is a sleep
//!   profile, not an error).
//!
//! Only one profile is manually active at a time (turning one
//! on replaces the previous), but a scheduled profile can be
//! active alongside it. A conversation notifies only when
//! *every* active profile allows it. Calls are suppressed the
//! same way unless the profile allows calls or the caller is
//! an allowed exception.
//!
//! Time is supplied by the caller as Unix millis plus the
//! device's local UTC offset in minutes, so this module stays
//! pure and testable; the app reads the real offset from the
//! platform (Android `TimeZone`, desktop local time).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{MessagingError, Result};

/// Notification profiles have no fixed count limit.
/// Profile name length has no fixed limit (Jami-style);
/// kept as `usize::MAX` for API compatibility.
pub const MAX_PROFILE_NAME_CHARS: usize = usize::MAX;
/// Day bits: Monday is bit 0 … Sunday is bit 6.
pub const DAYS_ALL: u8 = 0x7f;
/// Monday–Friday.
pub const DAYS_WEEKDAYS: u8 = 0x1f;
/// Saturday + Sunday.
pub const DAYS_WEEKEND: u8 = 0x60;

const MINUTES_PER_DAY: i64 = 1_440;
const MILLIS_PER_DAY: i64 = 86_400_000;

/// One notification profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationProfile {
    /// Stable id (app-generated, never shown).
    pub id: String,
    /// User-chosen name ("Work", "Sleep", …).
    pub name: String,
    /// Whether the weekly schedule below is armed.
    #[serde(default)]
    pub schedule_enabled: bool,
    /// Schedule days, Monday = bit 0 … Sunday = bit 6. For an
    /// overnight window the day is the day the window *starts*.
    #[serde(default = "default_days")]
    pub days_mask: u8,
    /// Schedule start, local minutes after midnight (0–1439).
    #[serde(default = "default_start_minute")]
    pub start_minute: u16,
    /// Schedule end, local minutes after midnight (0–1439),
    /// exclusive. `end <= start` means the window crosses
    /// midnight into the next day.
    #[serde(default = "default_end_minute")]
    pub end_minute: u16,
    /// Conversation ids that still notify while active.
    #[serde(default)]
    pub allowed_conversations: BTreeSet<String>,
    /// Whether calls ring while active (allowed conversations
    /// always ring).
    #[serde(default)]
    pub allow_calls: bool,
}

fn default_days() -> u8 {
    DAYS_ALL
}
fn default_start_minute() -> u16 {
    22 * 60
}
fn default_end_minute() -> u16 {
    7 * 60
}

impl NotificationProfile {
    /// A new profile with a sleep-shaped default schedule
    /// (every day 22:00–07:00), schedule disarmed until the
    /// user turns it on.
    #[must_use]
    pub fn new(id: String, name: String) -> Self {
        Self {
            id,
            name,
            schedule_enabled: false,
            days_mask: default_days(),
            start_minute: default_start_minute(),
            end_minute: default_end_minute(),
            allowed_conversations: BTreeSet::new(),
            allow_calls: false,
        }
    }

    /// Whether the armed schedule covers this local moment.
    #[must_use]
    pub fn schedule_active(&self, now_millis: u64, utc_offset_minutes: i32) -> bool {
        if !self.schedule_enabled || self.days_mask == 0 {
            return false;
        }
        let (weekday, minute) = local_weekday_minute(now_millis, utc_offset_minutes);
        let start = i64::from(self.start_minute);
        let end = i64::from(self.end_minute);
        if start < end {
            day_in_mask(self.days_mask, weekday) && minute >= start && minute < end
        } else {
            // Overnight: evening part belongs to today's bit,
            // morning part to yesterday's.
            (day_in_mask(self.days_mask, weekday) && minute >= start)
                || (day_in_mask(self.days_mask, (weekday + 6) % 7) && minute < end)
        }
    }

    /// Whether this profile lets `conversation_id` notify.
    #[must_use]
    pub fn allows(&self, conversation_id: &str) -> bool {
        self.allowed_conversations.contains(conversation_id)
    }
}

fn day_in_mask(mask: u8, weekday_mon0: i64) -> bool {
    mask & (1u8 << u8::try_from(weekday_mon0).unwrap_or(0)) != 0
}

/// Local (weekday Monday=0…Sunday=6, minute of day) for Unix
/// `now_millis` at `utc_offset_minutes` east of UTC.
#[must_use]
pub fn local_weekday_minute(now_millis: u64, utc_offset_minutes: i32) -> (i64, i64) {
    let local_millis =
        i64::try_from(now_millis).unwrap_or(i64::MAX) + i64::from(utc_offset_minutes) * 60_000;
    let days = local_millis.div_euclid(MILLIS_PER_DAY);
    let minute = local_millis.rem_euclid(MILLIS_PER_DAY) / 60_000;
    // 1970-01-01 was a Thursday (Monday=0 → Thursday=3).
    let weekday = (days + 3).rem_euclid(7);
    debug_assert!((0..MINUTES_PER_DAY).contains(&minute));
    (weekday, minute)
}

/// Validate a profile name: trimmed, non-empty, bounded.
///
/// # Errors
///
/// Returns an error for an empty or over-long name.
pub fn validate_profile_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(MessagingError::Invalid(
            "profile name must not be empty".into(),
        ));
    }
    if trimmed.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(MessagingError::Invalid(format!(
            "profile name is longer than {MAX_PROFILE_NAME_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Parse an `"HH:MM"` local time into minutes after midnight.
///
/// # Errors
///
/// Returns an error unless the text is exactly a 24-hour
/// `HH:MM` time.
pub fn parse_hh_mm(text: &str) -> Result<u16> {
    let invalid = || MessagingError::Invalid(format!("not a HH:MM time: {text:?}"));
    let (hours, minutes) = text.trim().split_once(':').ok_or_else(invalid)?;
    if hours.len() != 2 || minutes.len() != 2 {
        return Err(invalid());
    }
    let hours: u16 = hours.parse().map_err(|_| invalid())?;
    let minutes: u16 = minutes.parse().map_err(|_| invalid())?;
    if hours > 23 || minutes > 59 {
        return Err(invalid());
    }
    Ok(hours * 60 + minutes)
}

/// Format minutes after midnight as `"HH:MM"`.
#[must_use]
pub fn format_hh_mm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

/// All profiles plus the manual activation, serialisable for
/// app-side persistence in the encrypted store.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationProfileBook {
    profiles: Vec<NotificationProfile>,
    /// Manually turned-on profile id, if any.
    #[serde(default)]
    manual_active_id: Option<String>,
    /// When the manual activation ends (`None` = until turned
    /// off; only meaningful with `manual_active_id`).
    #[serde(default)]
    manual_until_millis: Option<u64>,
}

impl NotificationProfileBook {
    /// Empty book (no profiles, nothing silenced).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every profile, in creation order.
    #[must_use]
    pub fn profiles(&self) -> &[NotificationProfile] {
        &self.profiles
    }

    /// One profile by id.
    #[must_use]
    pub fn profile(&self, id: &str) -> Option<&NotificationProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    fn profile_mut(&mut self, id: &str) -> Result<&mut NotificationProfile> {
        self.profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .ok_or_else(|| MessagingError::Invalid("unknown notification profile".into()))
    }

    /// Create a profile. Names are unique case-insensitively,
    /// like Signal's list.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid/duplicate name.
    pub fn create(&mut self, id: String, name: &str) -> Result<()> {
        let name = validate_profile_name(name)?;
        if self
            .profiles
            .iter()
            .any(|profile| profile.name.eq_ignore_ascii_case(&name))
        {
            return Err(MessagingError::Invalid(format!(
                "a profile named {name:?} already exists"
            )));
        }
        self.profiles.push(NotificationProfile::new(id, name));
        Ok(())
    }

    /// Delete a profile (and its manual activation, if any).
    /// Returns whether it existed.
    pub fn delete(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|profile| profile.id != id);
        if self.manual_active_id.as_deref() == Some(id) {
            self.manual_active_id = None;
            self.manual_until_millis = None;
        }
        self.profiles.len() != before
    }

    /// Turn a profile on now, replacing any other manual
    /// activation. `until_millis` bounds it (`None` = until
    /// turned off).
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown profile or a deadline
    /// that is not in the future.
    pub fn activate(&mut self, id: &str, until_millis: Option<u64>, now_millis: u64) -> Result<()> {
        if self.profile(id).is_none() {
            return Err(MessagingError::Invalid(
                "unknown notification profile".into(),
            ));
        }
        if until_millis.is_some_and(|until| until <= now_millis) {
            return Err(MessagingError::Invalid(
                "profile deadline must be in the future".into(),
            ));
        }
        self.manual_active_id = Some(id.to_string());
        self.manual_until_millis = until_millis;
        Ok(())
    }

    /// Turn the manual activation off (schedules still apply).
    /// Returns whether one was on.
    pub fn deactivate(&mut self) -> bool {
        let was = self.manual_active_id.take().is_some();
        self.manual_until_millis = None;
        was
    }

    /// The manually active profile id at `now_millis`
    /// (an expired bounded activation reads as off).
    #[must_use]
    pub fn manual_active_id(&self, now_millis: u64) -> Option<&str> {
        match (&self.manual_active_id, self.manual_until_millis) {
            (Some(id), Some(until)) if now_millis >= until => {
                let _ = id;
                None
            }
            (Some(id), _) => Some(id.as_str()),
            (None, _) => None,
        }
    }

    /// Drop an expired bounded manual activation. Returns
    /// whether the book changed (persist it then).
    pub fn sweep_expired(&mut self, now_millis: u64) -> bool {
        if self.manual_active_id.is_some()
            && self
                .manual_until_millis
                .is_some_and(|until| now_millis >= until)
        {
            self.deactivate();
            true
        } else {
            false
        }
    }

    /// Raw manual activation (id + deadline), even when the
    /// deadline has passed — sync capture reads this so an
    /// expired bounded activation is not mistaken for a
    /// user turning the profile off.
    #[must_use]
    pub fn manual_activation(&self) -> (Option<&str>, Option<u64>) {
        (self.manual_active_id.as_deref(), self.manual_until_millis)
    }

    /// Rebuild a book from synced parts (app-side apply).
    /// A manual id naming no live profile is dropped rather
    /// than silencing everything behind a ghost.
    #[must_use]
    pub fn from_parts(
        profiles: Vec<NotificationProfile>,
        manual_active_id: Option<String>,
        manual_until_millis: Option<u64>,
    ) -> Self {
        let manual_active_id =
            manual_active_id.filter(|id| profiles.iter().any(|profile| &profile.id == id));
        let manual_until_millis = if manual_active_id.is_some() {
            manual_until_millis
        } else {
            None
        };
        Self {
            profiles,
            manual_active_id,
            manual_until_millis,
        }
    }

    /// Whether one profile is active now (manual or schedule).
    #[must_use]
    pub fn is_active(&self, id: &str, now_millis: u64, utc_offset_minutes: i32) -> bool {
        if self.manual_active_id(now_millis) == Some(id) {
            return true;
        }
        self.profile(id)
            .is_some_and(|profile| profile.schedule_active(now_millis, utc_offset_minutes))
    }

    /// Every profile active now.
    #[must_use]
    pub fn active_profiles(
        &self,
        now_millis: u64,
        utc_offset_minutes: i32,
    ) -> Vec<&NotificationProfile> {
        self.profiles
            .iter()
            .filter(|profile| self.is_active(&profile.id, now_millis, utc_offset_minutes))
            .collect()
    }

    /// Name of the first active profile silencing this
    /// conversation, if any — the notification decision.
    /// Allowed exceptions notify; with several active
    /// profiles every one of them must allow the chat.
    #[must_use]
    pub fn suppressing_profile(
        &self,
        conversation_id: &str,
        now_millis: u64,
        utc_offset_minutes: i32,
    ) -> Option<&str> {
        self.active_profiles(now_millis, utc_offset_minutes)
            .into_iter()
            .find(|profile| !profile.allows(conversation_id))
            .map(|profile| profile.name.as_str())
    }

    /// Whether an incoming call from this conversation should
    /// ring: allowed exceptions and profiles that allow calls
    /// ring; any other active profile silences it.
    #[must_use]
    pub fn call_suppressed(
        &self,
        conversation_id: &str,
        now_millis: u64,
        utc_offset_minutes: i32,
    ) -> bool {
        self.active_profiles(now_millis, utc_offset_minutes)
            .into_iter()
            .any(|profile| !profile.allow_calls && !profile.allows(conversation_id))
    }

    /// Arm/disarm and set a profile's weekly schedule.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown profile, an empty day
    /// mask, out-of-range minutes, or start == end (a
    /// zero-length — or ambiguous 24-hour — window).
    pub fn set_schedule(
        &mut self,
        id: &str,
        enabled: bool,
        days_mask: u8,
        start_minute: u16,
        end_minute: u16,
    ) -> Result<()> {
        if days_mask == 0 || days_mask & !DAYS_ALL != 0 {
            return Err(MessagingError::Invalid(
                "schedule needs at least one day".into(),
            ));
        }
        if start_minute >= 1_440 || end_minute >= 1_440 {
            return Err(MessagingError::Invalid("schedule time out of range".into()));
        }
        if start_minute == end_minute {
            return Err(MessagingError::Invalid(
                "schedule start and end must differ".into(),
            ));
        }
        let profile = self.profile_mut(id)?;
        profile.schedule_enabled = enabled;
        profile.days_mask = days_mask;
        profile.start_minute = start_minute;
        profile.end_minute = end_minute;
        Ok(())
    }

    /// Toggle one schedule day (Monday = 0 … Sunday = 6).
    /// Refuses to clear the last day.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown profile/day or when
    /// the toggle would leave no days.
    pub fn toggle_schedule_day(&mut self, id: &str, weekday_mon0: u8) -> Result<u8> {
        if weekday_mon0 > 6 {
            return Err(MessagingError::Invalid("unknown weekday".into()));
        }
        let profile = self.profile_mut(id)?;
        let next = profile.days_mask ^ (1u8 << weekday_mon0);
        if next == 0 {
            return Err(MessagingError::Invalid(
                "schedule needs at least one day".into(),
            ));
        }
        profile.days_mask = next;
        Ok(next)
    }

    /// Allow/disallow one conversation exception. Returns the
    /// new allowed-ness.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown profile.
    pub fn toggle_allowed(&mut self, id: &str, conversation_id: &str) -> Result<bool> {
        let profile = self.profile_mut(id)?;
        if profile.allowed_conversations.remove(conversation_id) {
            Ok(false)
        } else {
            profile
                .allowed_conversations
                .insert(conversation_id.to_string());
            Ok(true)
        }
    }

    /// Set whether calls ring while the profile is active.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown profile.
    pub fn set_allow_calls(&mut self, id: &str, allow: bool) -> Result<()> {
        self.profile_mut(id)?.allow_calls = allow;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Opt-in own-device sync
//
// Profiles are device-local by default. When the user turns
// sync on (on each device — sending and receiving are both
// gated), this book rides the ratchet between own linked
// devices. Allowed-exception chats are keyed canonically
// (`direct:<peer identity>`, `group:<id>`, `channel:<id>`,
// `saved:self`, `unknown:<id>`) because direct-chat local
// ids differ between devices; the app maps local ids to
// keys on capture and back on apply. Merge is per profile
// (last-writer-wins + delete tombstones) plus a separately
// stamped manual activation, so concurrent edits to
// different profiles union instead of clobbering.

/// One synced profile entry. `deleted` is the tombstone: a
/// stale sibling copy can never resurrect the profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedNotificationProfile {
    /// The profile; `allowed_conversations` holds canonical
    /// conversation keys, not local ids.
    pub profile: NotificationProfile,
    /// Last local change (Unix millis); 0 = pre-sync
    /// baseline captured before sync was first enabled.
    #[serde(default)]
    pub updated_millis: u64,
    /// Delete tombstone.
    #[serde(default)]
    pub deleted: bool,
}

impl SyncedNotificationProfile {
    fn same_content(&self, other: &Self) -> bool {
        self.profile == other.profile && self.deleted == other.deleted
    }

    /// Deterministic tie-break for equal stamps (baseline
    /// conflicts, same-millisecond edits): a tombstone beats
    /// a live copy, then the greater serialised content
    /// wins, so every device converges on the same entry.
    fn tie_wins_over(&self, other: &Self) -> bool {
        if self.deleted != other.deleted {
            return self.deleted;
        }
        let mine = serde_json::to_string(&self.profile).unwrap_or_default();
        let theirs = serde_json::to_string(&other.profile).unwrap_or_default();
        mine > theirs
    }
}

/// The manual "turn on now" activation as synced state.
/// `profile_id: None` is the turned-off tombstone.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedManualActivation {
    /// Manually active profile id, if any.
    #[serde(default)]
    pub profile_id: Option<String>,
    /// Bounded-activation deadline (Unix millis).
    #[serde(default)]
    pub until_millis: Option<u64>,
    /// Last local change (Unix millis); 0 = baseline.
    #[serde(default)]
    pub updated_millis: u64,
}

/// The whole opt-in sync book.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationProfileSyncBook {
    /// Profile entries incl. tombstones, creation order.
    #[serde(default)]
    pub profiles: Vec<SyncedNotificationProfile>,
    /// Manual activation, stamped separately so turning a
    /// profile on/off never rewrites profile definitions.
    #[serde(default)]
    pub manual: SyncedManualActivation,
}

fn valid_canonical_key(key: &str) -> bool {
    let Some((kind, rest)) = key.split_once(':') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    match kind {
        "direct" | "group" | "channel" | "unknown" | "direct-id" => true,
        "saved" => rest == "self",
        _ => false,
    }
}

impl NotificationProfileSyncBook {
    /// Exact-shape validation of a received book. Anything
    /// malformed refuses the whole snapshot rather than
    /// applying a profile that silences the wrong chats.
    #[must_use]
    pub fn validate(&self) -> bool {
        let mut ids = BTreeSet::new();
        for entry in &self.profiles {
            let profile = &entry.profile;
            if profile.id.is_empty()
                || !ids.insert(profile.id.as_str())
                || validate_profile_name(&profile.name).is_ok_and(|trimmed| trimmed != profile.name)
                || validate_profile_name(&profile.name).is_err()
                || profile.days_mask == 0
                || profile.days_mask & !DAYS_ALL != 0
                || profile.start_minute >= 1_440
                || profile.end_minute >= 1_440
                || profile.start_minute == profile.end_minute
                || !profile
                    .allowed_conversations
                    .iter()
                    .all(|key| valid_canonical_key(key))
            {
                return false;
            }
        }
        // A deadline without an activation, or a zero
        // deadline, is a shape no local mutation produces.
        !(self.manual.profile_id.is_none() && self.manual.until_millis.is_some())
            && self.manual.until_millis != Some(0)
            && self
                .manual
                .profile_id
                .as_deref()
                .is_none_or(|id| !id.is_empty())
    }

    /// Newest stamp anywhere in the book (clock-skew guard).
    #[must_use]
    pub fn newest_stamp(&self) -> u64 {
        self.profiles
            .iter()
            .map(|entry| entry.updated_millis)
            .chain([self.manual.updated_millis])
            .max()
            .unwrap_or(0)
    }

    /// Merge a sibling book: per-profile last-writer-wins
    /// with tombstones, manual activation by its own stamp.
    /// Returns whether anything changed. Idempotent; a stale
    /// snapshot never resurrects a deleted profile or a
    /// turned-off activation.
    pub fn merge(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for incoming in &other.profiles {
            match self
                .profiles
                .iter_mut()
                .find(|entry| entry.profile.id == incoming.profile.id)
            {
                Some(entry) => {
                    let wins = incoming.updated_millis > entry.updated_millis
                        || (incoming.updated_millis == entry.updated_millis
                            && !entry.same_content(incoming)
                            && incoming.tie_wins_over(entry));
                    if wins {
                        *entry = incoming.clone();
                        changed = true;
                    }
                }
                None => {
                    self.profiles.push(incoming.clone());
                    changed = true;
                }
            }
        }
        let manual_wins = other.manual.updated_millis > self.manual.updated_millis
            || (other.manual.updated_millis == self.manual.updated_millis
                && other.manual != self.manual
                && (&other.manual.profile_id, other.manual.until_millis)
                    > (&self.manual.profile_id, self.manual.until_millis));
        if manual_wins {
            self.manual = other.manual.clone();
            changed = true;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-19 is a Saturday. 00:00 UTC that day:
    // days since epoch for 2026-12-19 = 20806 (checked against
    // the civil calendar), so millis = 20806 * 86_400_000.
    const SAT_UTC_MIDNIGHT: u64 = 20_806 * 86_400_000;
    const HOUR: u64 = 3_600_000;

    fn book_with_sleep() -> NotificationProfileBook {
        let mut book = NotificationProfileBook::new();
        book.create("sleep".into(), "Sleep").unwrap();
        book
    }

    #[test]
    fn local_weekday_minute_uses_offset() {
        // Saturday 00:00 UTC; Dhaka (+06:00) is 06:00 Saturday,
        // UTC-05:00 is still Friday 19:00.
        assert_eq!(local_weekday_minute(SAT_UTC_MIDNIGHT, 0), (5, 0));
        assert_eq!(local_weekday_minute(SAT_UTC_MIDNIGHT, 360), (5, 360));
        assert_eq!(local_weekday_minute(SAT_UTC_MIDNIGHT, -300), (4, 19 * 60));
        // Kathmandu (+05:45): Saturday 00:00 UTC is 05:45
        // Saturday; Friday 18:30 UTC is already Saturday
        // 00:15 there — the weekday flips on the 45 minutes.
        assert_eq!(local_weekday_minute(SAT_UTC_MIDNIGHT, 345), (5, 345));
        assert_eq!(
            local_weekday_minute(SAT_UTC_MIDNIGHT - 5 * HOUR - 30 * 60_000, 345),
            (5, 15)
        );
    }

    #[test]
    fn schedule_follows_travel_and_dst_wall_clock() {
        // Sleep 22:00–07:00 every day. The schedule stores
        // wall-clock minutes only; the caller supplies the
        // device's current offset at each decision, so the
        // same instant silences or not depending on where
        // the device is — travelling moves the window.
        let mut book = book_with_sleep();
        book.set_schedule("sleep", true, DAYS_ALL, 22 * 60, 7 * 60)
            .unwrap();
        // Saturday 17:00 UTC: 23:00 in Dhaka (+06:00, inside
        // the window), 12:00 in New York (-05:00, outside).
        let instant = SAT_UTC_MIDNIGHT + 17 * HOUR;
        assert!(book.is_active("sleep", instant, 360));
        assert!(!book.is_active("sleep", instant, -300));
        // DST spring forward (offset +01:00 → +02:00 at
        // 01:00 UTC): local 02:00–02:59 never happens, so a
        // 02:00–03:00 window simply does not fire that day
        // instead of firing an hour late; 03:30 local (after
        // the jump) is outside it either way.
        book.set_schedule("sleep", true, DAYS_ALL, 2 * 60, 3 * 60)
            .unwrap();
        let before_jump = SAT_UTC_MIDNIGHT + HOUR / 2; // 01:30 local (+01:00)
        let after_jump = SAT_UTC_MIDNIGHT + 3 * HOUR / 2; // 03:30 local (+02:00)
        assert!(!book.is_active("sleep", before_jump, 60));
        assert!(!book.is_active("sleep", after_jump, 120));
        // DST fall back (offset +02:00 → +01:00): the
        // repeated 02:00–02:59 hour is inside the window
        // both times it occurs — silencing twice is the
        // safe direction for a sleep profile.
        let first_pass = SAT_UTC_MIDNIGHT + HOUR / 2; // 02:30 local (+02:00)
        let second_pass = SAT_UTC_MIDNIGHT + 3 * HOUR / 2; // 02:30 local (+01:00)
        assert!(book.is_active("sleep", first_pass, 120));
        assert!(book.is_active("sleep", second_pass, 60));
    }

    #[test]
    fn overnight_schedule_starts_on_masked_day() {
        let mut book = book_with_sleep();
        // Weeknights only: Mon–Fri 22:00–07:00.
        book.set_schedule("sleep", true, DAYS_WEEKDAYS, 22 * 60, 7 * 60)
            .unwrap();
        // Saturday 23:00 UTC: Saturday not masked → inactive.
        assert!(!book.is_active("sleep", SAT_UTC_MIDNIGHT + 23 * HOUR, 0));
        // Sunday 03:00 UTC: window would have started Saturday
        // (unmasked) → inactive.
        assert!(!book.is_active("sleep", SAT_UTC_MIDNIGHT + 27 * HOUR, 0));
        // Monday 23:00 UTC → active; Tuesday 03:00 (started
        // Monday) → active; Tuesday 08:00 → inactive.
        let monday = SAT_UTC_MIDNIGHT + 2 * 86_400_000;
        assert!(book.is_active("sleep", monday + 23 * HOUR, 0));
        assert!(book.is_active("sleep", monday + 27 * HOUR, 0));
        assert!(!book.is_active("sleep", monday + 32 * HOUR, 0));
        // Disarmed schedule never fires.
        book.set_schedule("sleep", false, DAYS_WEEKDAYS, 22 * 60, 7 * 60)
            .unwrap();
        assert!(!book.is_active("sleep", monday + 23 * HOUR, 0));
    }

    #[test]
    fn manual_activation_exceptions_and_expiry() {
        let mut book = book_with_sleep();
        book.create("work".into(), "Work").unwrap();
        book.toggle_allowed("sleep", "family").unwrap();
        book.activate("sleep", Some(1_000 + HOUR), 1_000).unwrap();
        assert_eq!(book.suppressing_profile("family", 2_000, 0), None);
        assert_eq!(book.suppressing_profile("news", 2_000, 0), Some("Sleep"));
        assert!(book.call_suppressed("news", 2_000, 0));
        assert!(!book.call_suppressed("family", 2_000, 0));
        // Expired bounded activation silences nothing.
        assert_eq!(book.suppressing_profile("news", 1_000 + HOUR, 0), None);
        assert!(book.sweep_expired(1_000 + HOUR));
        assert!(!book.sweep_expired(1_000 + HOUR));
        // Turning Work on replaces Sleep; allow-calls rings.
        book.activate("sleep", None, 5_000).unwrap();
        book.activate("work", None, 6_000).unwrap();
        assert_eq!(book.manual_active_id(6_000), Some("work"));
        book.set_allow_calls("work", true).unwrap();
        assert!(!book.call_suppressed("news", 6_000, 0));
        assert_eq!(book.suppressing_profile("news", 6_000, 0), Some("Work"));
        assert!(book.deactivate());
        assert_eq!(book.suppressing_profile("news", 6_000, 0), None);
        // Bad deadlines and unknown profiles are refused.
        assert!(book.activate("work", Some(6_000), 6_000).is_err());
        assert!(book.activate("nope", None, 6_000).is_err());
    }

    #[test]
    fn validation_and_serde_round_trip() {
        let mut book = book_with_sleep();
        assert!(book.create("x".into(), "  ").is_err());
        assert!(book.create("x".into(), "sleep").is_err(), "duplicate name");
        // Profile names are unlimited (no fixed cap).
        assert!(book.create("long".into(), &"n".repeat(200)).is_ok());
        assert!(book.delete("long"));
        assert!(book.set_schedule("sleep", true, 0, 60, 120).is_err());
        assert!(book.set_schedule("sleep", true, DAYS_ALL, 60, 60).is_err());
        assert!(
            book.set_schedule("sleep", true, DAYS_ALL, 1_440, 60)
                .is_err()
        );
        assert_eq!(parse_hh_mm("22:30").unwrap(), 22 * 60 + 30);
        assert!(parse_hh_mm("24:00").is_err());
        assert!(parse_hh_mm("9:00").is_err());
        assert_eq!(format_hh_mm(7 * 60 + 5), "07:05");
        // Last schedule day cannot be toggled off.
        book.set_schedule("sleep", true, 0x01, 22 * 60, 7 * 60)
            .unwrap();
        assert!(book.toggle_schedule_day("sleep", 0).is_err());
        assert_eq!(book.toggle_schedule_day("sleep", 1).unwrap(), 0x03);
        let json = serde_json::to_string(&book).unwrap();
        assert_eq!(
            serde_json::from_str::<NotificationProfileBook>(&json).unwrap(),
            book
        );
        assert!(book.delete("sleep"));
        assert!(!book.delete("sleep"));
    }
    fn sync_entry(id: &str, name: &str, stamp: u64, deleted: bool) -> SyncedNotificationProfile {
        let mut profile = NotificationProfile::new(id.into(), name.into());
        profile.allowed_conversations.insert("direct:peer-a".into());
        SyncedNotificationProfile {
            profile,
            updated_millis: stamp,
            deleted,
        }
    }

    #[test]
    fn sync_merge_unions_tombstones_and_manual() {
        let mut mine = NotificationProfileSyncBook {
            profiles: vec![sync_entry("sleep", "Sleep", 100, false)],
            manual: SyncedManualActivation {
                profile_id: Some("sleep".into()),
                until_millis: Some(9_999),
                updated_millis: 100,
            },
        };
        let sibling = NotificationProfileSyncBook {
            profiles: vec![
                // Deleted later on the sibling: tombstone wins.
                sync_entry("sleep", "Sleep", 200, true),
                // Created concurrently there: unions in.
                sync_entry("work", "Work", 150, false),
            ],
            manual: SyncedManualActivation {
                profile_id: None,
                until_millis: None,
                updated_millis: 200,
            },
        };
        assert!(mine.merge(&sibling));
        assert!(mine.profiles[0].deleted);
        assert_eq!(mine.profiles.len(), 2);
        assert_eq!(mine.manual.profile_id, None);
        // Idempotent, and a stale pre-delete snapshot cannot
        // resurrect the profile or the activation.
        assert!(!mine.merge(&sibling));
        let stale = NotificationProfileSyncBook {
            profiles: vec![sync_entry("sleep", "Sleep", 100, false)],
            manual: SyncedManualActivation {
                profile_id: Some("sleep".into()),
                until_millis: None,
                updated_millis: 100,
            },
        };
        assert!(!mine.merge(&stale));
        assert!(mine.profiles[0].deleted);
        assert_eq!(mine.newest_stamp(), 200);
        assert!(mine.validate());
    }

    #[test]
    fn sync_validate_refuses_malformed_books() {
        let mut book = NotificationProfileSyncBook {
            profiles: vec![sync_entry("sleep", "Sleep", 0, false)],
            manual: SyncedManualActivation::default(),
        };
        assert!(book.validate(), "baseline book is valid");
        book.profiles.push(sync_entry("sleep", "Again", 0, false));
        assert!(!book.validate(), "duplicate id");
        book.profiles.pop();
        book.profiles[0]
            .profile
            .allowed_conversations
            .insert("not-a-canonical-key".into());
        assert!(!book.validate(), "local id leaked as exception key");
        book.profiles[0].profile.allowed_conversations.clear();
        book.profiles[0].profile.days_mask = 0;
        assert!(!book.validate(), "empty schedule days");
        book.profiles[0].profile.days_mask = DAYS_ALL;
        book.manual.until_millis = Some(123);
        assert!(!book.validate(), "deadline without activation");
    }
}
