//! Backup reminder schedule — Settings → Backup &
//! security.
//!
//! The user picks how often Aether should remind them to
//! export an encrypted backup: off, weekly, every two
//! weeks, monthly (default), or every three months. The
//! schedule is anchored on the last successful export
//! (`last_backup_at_millis`); a device that has never
//! backed up is due immediately, because that is exactly
//! the state the reminder exists for. A due reminder
//! shows as a banner in the Backup section and posts one
//! generic Reminder notification per due instant — never
//! message content, no shade actions, and it respects
//! the global notifications toggle (firing waits,
//! catch-up style, until notifications return).
//!
//! "Remind me tomorrow" snoozes for a day; exporting a
//! backup re-anchors the schedule and clears the snooze.
//! Changing the schedule also clears any snooze, so the
//! new interval is what the user sees.
//!
//! Honest limit: there is no OS alarm. The check runs
//! from the node housekeeping tick while the process
//! lives, and an overdue reminder catches up on the
//! next launch — a reminder due while the app is killed
//! for a week notifies on reopen, not on the due day.
//! The schedule is device-local (it describes this
//! device's backup habit, like the notifications
//! toggle); it travels inside encrypted backups with
//! the rest of extra settings but is not synced live
//! between linked devices.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aether_push::{NotificationKind, NotificationLabels, NotificationRequest};
use tracing::{info, warn};

use crate::{AppState, ExtraSettings, now_millis, save_extra_settings, tr};

/// Schedule presets in days; 0 = off.
pub(crate) const REMINDER_PRESET_DAYS: [u32; 5] = [0, 7, 14, 30, 90];
pub(crate) const DEFAULT_REMINDER_DAYS: u32 = 30;
const DAY_MILLIS: u64 = 86_400_000;
/// Housekeeping runs far more often than a daily-scale
/// reminder needs.
const TICK_INTERVAL_MILLIS: u64 = 60_000;
static LAST_TICK_MILLIS: AtomicU64 = AtomicU64::new(0);

/// Snap a stored/UI value to a preset; anything foreign
/// falls back to monthly, never to a wild interval.
pub(crate) fn normalize_days(days: u32) -> u32 {
    if REMINDER_PRESET_DAYS.contains(&days) {
        days
    } else {
        DEFAULT_REMINDER_DAYS
    }
}

/// The instant the current reminder falls due, or `None`
/// when reminders are off. Never backed up = due at 0
/// (immediately). A snooze pushes the instant out but
/// never pulls it earlier than the schedule.
pub(crate) fn due_at_millis(extra: &ExtraSettings) -> Option<u64> {
    let days = normalize_days(extra.backup_reminder_days);
    if days == 0 {
        return None;
    }
    let scheduled = if extra.last_backup_at_millis == 0 {
        0
    } else {
        extra
            .last_backup_at_millis
            .saturating_add(u64::from(days) * DAY_MILLIS)
    };
    Some(scheduled.max(extra.backup_reminder_snoozed_until_millis))
}

pub(crate) fn is_due(extra: &ExtraSettings, now: u64) -> bool {
    due_at_millis(extra).is_some_and(|due| now >= due)
}

/// Status line for the Backup section: when the next
/// reminder falls due (or that it is due now / off).
/// `civil_date` renders the UTC date like the
/// last-backup line above it.
pub(crate) fn status_line(extra: &ExtraSettings, bn: bool, now: u64) -> String {
    let days = normalize_days(extra.backup_reminder_days);
    if days == 0 {
        return if bn {
            "ব্যাকআপ অনুস্মারক বন্ধ।".to_string()
        } else {
            "Backup reminders are off.".to_string()
        };
    }
    let Some(due) = due_at_millis(extra) else {
        return String::new();
    };
    if now >= due {
        return if bn {
            if extra.last_backup_at_millis == 0 {
                "এখনো কোনো ব্যাকআপ নেওয়া হয়নি — এখনই একটি এনক্রিপ্ট করা ব্যাকআপ রপ্তানি করুন।".to_string()
            } else {
                "ব্যাকআপের সময় হয়েছে — একটি নতুন এনক্রিপ্ট করা ব্যাকআপ রপ্তানি করুন।".to_string()
            }
        } else if extra.last_backup_at_millis == 0 {
            "No backup yet — export an encrypted backup now.".to_string()
        } else {
            "Time for a backup — export a fresh encrypted backup.".to_string()
        };
    }
    let (year, month, date) =
        crate::civil_date(i64::try_from(due / DAY_MILLIS).unwrap_or(i64::MAX));
    if bn {
        format!("পরবর্তী ব্যাকআপ অনুস্মারক: {year:04}-{month:02}-{date:02}।")
    } else {
        format!("Next backup reminder: {year:04}-{month:02}-{date:02}.")
    }
}

fn update_extra(state: &AppState, change: impl FnOnce(&mut ExtraSettings)) {
    let mut extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    change(&mut extra);
    if let Err(e) = save_extra_settings(&state.store, &state.data_dir, &extra) {
        warn!("backup reminder: could not persist settings: {e}");
    }
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
}

/// Apply a schedule pick from the UI: persist at once
/// and clear any snooze so the new interval governs.
pub(crate) fn set_schedule(state: &AppState, days: u32) {
    let days = normalize_days(days);
    update_extra(state, |extra| {
        extra.backup_reminder_days = days;
        extra.backup_reminder_snoozed_until_millis = 0;
    });
}

/// "Remind me tomorrow": snooze the due reminder a day.
pub(crate) fn snooze(state: &AppState) {
    let until = now_millis().saturating_add(DAY_MILLIS);
    update_extra(state, |extra| {
        extra.backup_reminder_snoozed_until_millis = until;
    });
}

/// A successful export re-anchors the schedule; called
/// from the export completion path alongside
/// `last_backup_at_millis`.
pub(crate) fn note_backup_exported(extra: &mut ExtraSettings) {
    extra.backup_reminder_snoozed_until_millis = 0;
    extra.backup_reminder_notified_for_millis = -1;
}

/// Fire the due reminder once per due instant. Called
/// from the node housekeeping tick; throttled inside.
pub(crate) fn tick(state: &Arc<AppState>) {
    let now = now_millis();
    let last = LAST_TICK_MILLIS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < TICK_INTERVAL_MILLIS {
        return;
    }
    LAST_TICK_MILLIS.store(now, Ordering::Relaxed);

    let extra = state
        .extra_settings
        .lock()
        .map_or_else(|_| ExtraSettings::default(), |guard| guard.clone());
    let Some(due) = due_at_millis(&extra) else {
        return;
    };
    let due_key = i64::try_from(due).unwrap_or(i64::MAX);
    if now < due || extra.backup_reminder_notified_for_millis == due_key {
        return;
    }
    // Global notifications off: wait (catch-up when they
    // come back on), do not burn the reminder.
    if !extra.notifications {
        return;
    }
    // Record before posting so a crash cannot re-notify
    // in a loop; one notification per due instant.
    update_extra(state, |extra| {
        extra.backup_reminder_notified_for_millis = due_key;
    });
    state.push.notify_request(NotificationRequest {
        kind: NotificationKind::Reminder,
        title: tr(state, "Backup reminder", "ব্যাকআপ অনুস্মারক").to_string(),
        body: tr(
            state,
            "Time to export an encrypted backup.",
            "এনক্রিপ্ট করা ব্যাকআপ রপ্তানির সময় হয়েছে।",
        )
        .to_string(),
        conversation_id: String::new(),
        peer_id: String::new(),
        sender_name: String::new(),
        is_group: false,
        unread_count: 1,
        allow_reply: false,
        silent_update: false,
        labels: NotificationLabels {
            reply: tr(state, "Reply", "উত্তর দিন").to_string(),
            reply_hint: tr(state, "Reply…", "উত্তর লিখুন…").to_string(),
            mark_read: tr(state, "Mark as read", "পঠিত হিসেবে চিহ্নিত করুন").to_string(),
            summary: tr(state, "Reminders", "মনে করানো").to_string(),
            ..Default::default()
        },
    });
    info!("backup reminder fired (due {due})");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extra(days: u32, last_backup: u64) -> ExtraSettings {
        ExtraSettings {
            backup_reminder_days: days,
            last_backup_at_millis: last_backup,
            ..ExtraSettings::default()
        }
    }

    #[test]
    fn presets_normalize_and_off_never_due() {
        assert_eq!(normalize_days(0), 0);
        assert_eq!(normalize_days(7), 7);
        assert_eq!(normalize_days(45), DEFAULT_REMINDER_DAYS);
        assert_eq!(due_at_millis(&extra(0, 0)), None);
        assert!(!is_due(&extra(0, 0), u64::MAX));
    }

    #[test]
    fn never_backed_up_is_due_immediately() {
        assert_eq!(due_at_millis(&extra(30, 0)), Some(0));
        assert!(is_due(&extra(30, 0), 1));
    }

    #[test]
    fn due_anchors_on_last_backup_plus_interval() {
        let last = 10 * DAY_MILLIS;
        let e = extra(7, last);
        assert_eq!(due_at_millis(&e), Some(17 * DAY_MILLIS));
        assert!(!is_due(&e, 17 * DAY_MILLIS - 1));
        assert!(is_due(&e, 17 * DAY_MILLIS));
    }

    #[test]
    fn snooze_pushes_out_never_pulls_earlier() {
        let mut e = extra(7, 10 * DAY_MILLIS);
        e.backup_reminder_snoozed_until_millis = 20 * DAY_MILLIS;
        assert_eq!(due_at_millis(&e), Some(20 * DAY_MILLIS));
        e.backup_reminder_snoozed_until_millis = 12 * DAY_MILLIS;
        assert_eq!(due_at_millis(&e), Some(17 * DAY_MILLIS));
        // Snooze also defers the never-backed-up prompt.
        let mut never = extra(30, 0);
        never.backup_reminder_snoozed_until_millis = 5 * DAY_MILLIS;
        assert!(!is_due(&never, 4 * DAY_MILLIS));
        assert!(is_due(&never, 5 * DAY_MILLIS));
    }

    #[test]
    fn export_clears_snooze_and_notified_marker() {
        let mut e = extra(30, 10 * DAY_MILLIS);
        e.backup_reminder_snoozed_until_millis = 99 * DAY_MILLIS;
        e.backup_reminder_notified_for_millis = i64::try_from(40 * DAY_MILLIS).unwrap();
        note_backup_exported(&mut e);
        assert_eq!(e.backup_reminder_snoozed_until_millis, 0);
        assert_eq!(e.backup_reminder_notified_for_millis, -1);
    }

    #[test]
    fn status_line_covers_off_due_and_next_in_both_languages() {
        assert!(status_line(&extra(0, 0), false, 0).contains("off"));
        assert!(status_line(&extra(0, 0), true, 0).contains("বন্ধ"));
        assert!(status_line(&extra(30, 0), false, 1).contains("No backup yet"));
        assert!(status_line(&extra(30, 0), true, 1).contains("এখনো"));
        let e = extra(7, 10 * DAY_MILLIS);
        assert!(status_line(&e, false, 11 * DAY_MILLIS).contains("Next backup reminder:"));
        assert!(status_line(&e, true, 11 * DAY_MILLIS).contains("পরবর্তী"));
        assert!(status_line(&e, false, 17 * DAY_MILLIS).contains("Time for a backup"));
    }
}
