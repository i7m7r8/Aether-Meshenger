# Backup reminder schedule

Settings → Backup & security now has a **Backup reminder**
picker: Off / Weekly / 2 weeks / Monthly (default) /
3 months, EN+BN, accessible selected state, 48px touch
targets (chip row pattern shared with clipboard auto-clear).

## Semantics

- Anchored on the last successful export
  (`last_backup_at_millis`): due = last export + interval.
- Never backed up = due immediately; the status line says so
  in both languages and the due state renders amber/bold.
- A due reminder posts **one** generic Reminder notification
  per due instant (own channel via `NotificationKind::Reminder`,
  no message content, no shade actions, empty conversation id),
  recorded before posting so a crash cannot re-notify in a loop.
- The global notifications toggle is respected catch-up style:
  firing waits until notifications return; the reminder is not
  burned.
- **Remind me tomorrow** snoozes a day (button shown only while
  due). Snooze pushes the due instant out, never earlier than
  the schedule. Exporting a backup re-anchors the schedule and
  clears snooze + notified marker; changing the schedule clears
  the snooze so the new interval governs.
- Status line under the last-backup info: off / due now
  (never-backed-up vs stale wording) / next reminder date
  (UTC civil date, same rendering as the last-backup line).
- Stored in encrypted extra settings
  (`backup_reminder_days`, `backup_reminder_snoozed_until_millis`,
  `backup_reminder_notified_for_millis`), serde-defaulted so old
  settings parse as monthly/unsnoozed/unnotified. Foreign stored
  values normalize to monthly, never a wild interval. A Settings
  save preserves the fields (the save literal previously also
  dropped the restore-drill fields — fixed in the same slice).
- Device-local: travels inside encrypted backups with extra
  settings, not live-synced between linked devices (it describes
  this device's backup habit, like the notifications toggle).

## Honest limits

- No OS alarm: the check runs from the node housekeeping tick
  (throttled to 60s) while the process lives; an overdue
  reminder catches up on next launch, not on the due day.
- The banner/status refresh on opening Settings wiring, schedule
  change, snooze, and export — not live while staring at the
  page across the due instant.
- Default monthly means existing never-backed-up installs get
  one due notification after update; Off is one tap away.

## Verification

Unit tests in `backup_reminder_app` (presets/off, never-backed-up
due, anchor arithmetic, snooze push-out-only, export reset,
EN+BN status lines). Integrated compile/test + Slint generation
(`set_backup_reminder_days/due`,
`on_backup_reminder_days_changed`, `on_backup_reminder_snooze`)
and manual CI are the integrator's verdict. Device proof owed:
picker persists across restart, due banner + snooze, one
notification only, notifications-off catch-up, export clears
due, BN 360px chip row, TalkBack selected state.
