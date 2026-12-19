# Notification profile timezone / travel audit

Question: when the user flies to another timezone (or DST
shifts), does a scheduled profile (e.g. Sleep 22:00–07:00)
silence at the right local hours, on this device and on
synced siblings?

## How it worked before this audit

- The core (`aether-messaging::notification_profiles`)
  stores wall-clock minutes only and takes
  `(now_millis, utc_offset_minutes)` per decision — pure
  and correct. Overnight windows belong to the start day;
  weekday flips are computed from the offset.
- The app supplied the offset from
  `chrono::Local::now().offset()` on every platform.

## Finding: chrono `Local` is the wrong source on Android

Chrono 0.4.46's Unix `Local` (read in the vendored source)
resolves the zone from the `TZ` environment variable or
`/etc/localtime`, caches it per thread, and invalidates
that cache only when the `TZ` hash or the
`/etc/localtime` mtime changes. Android normally has
neither `TZ` set nor a real `/etc/localtime`; chrono then
falls back to `iana-time-zone` (the
`persist.sys.timezone` property) plus bundled tz data —
and if any step of that fails, it **silently uses UTC**.
A Dhaka user would get a 22:00–07:00 sleep profile
silencing 04:00–13:00 local with no sign anything was
wrong, and on a ROM where `/etc/localtime` exists with a
fixed mtime the cached zone would not follow a timezone
change until the process (per thread) restarted.

## Fix

- Android now reads `java.util.TimeZone.getDefault()
  .getOffset(now)` over JNI
  (`android::local_utc_offset_minutes`), fresh at every
  notification/call decision and every profile-UI
  refresh. That is the zone Android itself is using,
  DST included, so travel and manual timezone changes
  apply to the very next message — no restart, no cache.
- Chrono remains the desktop source and the Android
  fallback before `android_main` publishes the activity
  or if JNI fails. A sanity gate accepts only real
  offsets (-12:00..=+14:00); a broken platform read
  falls back instead of silencing at a nonsense offset.
- Scheduled-send labels use the same helper, so they
  inherit the fix.

## Semantics, verified in core tests

- **Travel**: the window is wall-clock in the device's
  current zone (Signal behaviour). Same instant, Dhaka
  +06:00 inside Sleep, New York -05:00 outside —
  `schedule_follows_travel_and_dst_wall_clock`.
- **Synced siblings**: the schedule syncs as wall-clock
  minutes; each device evaluates in its own local time
  (already stated in the sync settings note EN+BN). A
  tablet left at home keeps silencing on home time
  while the travelling phone follows the destination.
- **DST spring forward**: a 02:00–03:00 window does not
  fire on the day 02:00–02:59 is skipped — it does not
  fire an hour late either.
- **DST fall back**: the repeated 02:00–02:59 hour is
  inside the window both times; double-silencing is the
  safe direction for a sleep profile.
- **Sub-hour zones**: +05:45 (Kathmandu) weekday/minute
  flips on the 45 minutes, tested.
- **Manual bounded activation and timed mutes** are
  absolute Unix deadlines: flying does not extend or
  shorten them. Only the weekly schedule is wall-clock.

## Honest limits

- Compile/test proof is the integrated CI run (parallel
  slice contention on the shared target dir); the JNI
  signature (`TimeZone.getDefault` /
  `getOffset(J)I`) is unproven until CI's Android
  cross-check and a device run.
- Device proof owed: set Sleep 22:00–07:00 in Dhaka,
  change the phone timezone to e.g. London, confirm the
  profile status and silencing follow London time
  without restarting the app; repeat across a DST
  boundary if available; BN settings note at 360px.
- If Android's own timezone is wrong (manual clock
  tampering), profiles follow the wrong zone — same as
  every other app; not defended here.
