//! Notification profiles, Signal style (local-only, no wire
//! frame — peers never learn a profile exists).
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

/// Most profiles a user may keep (Signal has no documented
/// cap; this only stops unbounded growth of the stored book).
pub const MAX_PROFILES: usize = 20;
/// Longest profile name, in characters.
pub const MAX_PROFILE_NAME_CHARS: usize = 40;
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
    /// Returns an error for an invalid/duplicate name or when
    /// [`MAX_PROFILES`] is reached.
    pub fn create(&mut self, id: String, name: &str) -> Result<()> {
        let name = validate_profile_name(name)?;
        if self.profiles.len() >= MAX_PROFILES {
            return Err(MessagingError::Invalid(format!(
                "at most {MAX_PROFILES} notification profiles"
            )));
        }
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
        assert!(book.create("x".into(), &"n".repeat(41)).is_err());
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
}
