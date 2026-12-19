# Scheduled-send timezone / travel audit

Question: a message is scheduled, then the user flies to
another timezone (or DST shifts). When does it fire, and
does the label tell the truth?

## Semantics found (correct core)

- The panel takes a **relative delay in minutes**
  (presets 15m / 1h / 3h / 1440m, or a typed value,
  1 minute to 1 year). `send_at = now_millis + delay`,
  stored as Unix millis in `ScheduledMessageRecord`.
- The due driver compares `send_at_millis <= now_millis`
  (system wall clock as Unix time). Timezone is not an
  input anywhere in storage or firing.
- So the send instant is **absolute**: travelling,
  changing the system timezone, or a DST transition does
  not move it. A message scheduled in Dhaka for
  "in 24 hours" fires 24 hours later whatever zone the
  phone is in then. This matches the relative-delay UI;
  there is no wall-clock ("tomorrow 09:00") picker whose
  meaning travel could reinterpret.
- Retry after a transient failure re-arms
  `now + 30s`, also absolute.

## Findings fixed

1. **Label used today's offset for a future clock.**
   `scheduled_time_label` rendered the send day/clock
   with the *current* UTC offset. Across a DST
   transition that is an hour off from the clock the
   device will read when the message fires (schedule
   Saturday noon EST for Sunday 09:00 EDT, label said
   "Tomorrow 08:00"). The label now takes two offsets:
   the offset **at the send instant** for the send
   day/clock, and the current offset for the
   Today/Tomorrow boundary.
   - Android: `TimeZone.getDefault().getOffset(instant)`
     over JNI (`android::local_utc_offset_minutes_at`) —
     the zone rules Android applies at that instant.
   - Desktop: chrono's local zone queried for the
     instant (`timestamp_millis_opt`), not `Local::now()`.
   - Both behind the existing sane-offset gate
     (-12:00..=+14:00), falling back to the current
     offset if the platform read fails.
   - Tests: US spring-forward and fall-back 2026,
     Dhaka/London travel on one instant, Kathmandu
     +05:45 (`scheduled_label_uses_offset_at_send_instant_across_dst`,
     `scheduled_label_travel_moves_label_not_instant`).
2. **"Tomorrow" preset was +24 hours.** The 1440-minute
   preset is a relative delay, not tomorrow wall-clock;
   scheduled at 23:00 it fires tomorrow 23:00, and after
   a flight the local clock reading differs again. The
   preset now says "24 hours" / "২৪ ঘণ্টা" — what it does.
3. **No year on far labels.** Scheduling reaches a year
   out, so "15 Dec 02:00" could be next year's. The
   label names the year whenever the send's local year
   is not the current local year, and the month name is
   Bengali in BN mode (was always English).
4. **Editing silently moved the send instant.** Loading
   a scheduled row for editing left the panel's stale
   delay value (default 60) in the field, so saving a
   text edit re-armed the row to now+that delay. The
   edit load now preloads the row's remaining delay
   (rounded up to whole minutes, clamped to the panel
   range), so an untouched delay keeps the instant
   (within the sub-minute rounding).
5. **Note now states the semantics** EN+BN: the time is
   a fixed moment; travelling does not move when it
   sends, only the local time shown.

## Verified unchanged

- Travel: same instant renders "Tomorrow 05:00" in
  Dhaka and "Tomorrow 23:00" in London (December);
  firing instant identical.
- Sub-hour zones keep their minutes in the label.
- Relative labels ("in 45m") are zone-free by
  construction and unchanged.
- Scheduled rows are per-device (no linked-device sync
  of scheduled sends), so a sibling in another zone
  neither fires nor relabels this device's rows.

## Honest limits

- There is still no wall-clock date/time picker: "send
  tomorrow 09:00 wherever I am" cannot be expressed;
  only delays. That is a feature gap, not a timezone
  bug, and the preset/note now say so honestly.
- Firing follows the device wall clock as Unix time.
  If the user (or a wrong automatic-time setting) moves
  the clock itself, due times move with it — same as
  every on-device scheduler without a server clock;
  not defended here.
- The label refreshes with the message list; a timezone
  change while the panel sits open re-renders on the
  next refresh, not instantly.
- Compile/test proof is the integrated CI run (parallel
  slice contention on the shared target dir); the JNI
  `getOffset(J)I` call is the same signature the
  notification-profile offset read already uses, now
  with a future instant.
- Device proof owed: schedule across a DST boundary
  (or set the zone to a DST zone and schedule past the
  transition) and confirm the label clock; schedule in
  Dhaka, change zone to London without restarting,
  confirm the row label follows London and the message
  still fires at the original instant; edit a scheduled
  row's text only and confirm the send time is kept;
  BN panel/note/preset at 360px.
