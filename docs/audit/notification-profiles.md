# Notification profiles + mute durations (Signal style)

Audit finding: the mute core (`aether-messaging::mute`,
1h/8h/2d/forever) existed but was completely unwired — no
way to mute a chat from the UI, the stored
`ConversationRecord.muted` bool was never set, and there
were no notification profiles at all.

## What shipped

- **Mute durations**: Signal presets 1 hour / 8 hours /
  1 day / 1 week / Always in the chat long-press sheet
  (1d/1w added to the core; legacy 2d variant kept for
  stored-state compatibility). Unmute row shows remaining
  time. Chat rows show a bell-off icon and a grey unread
  badge while muted (Signal behaviour). Timed mutes expire
  exactly at the deadline; the node tick sweeps and resyncs
  the stored bool. Bool-only mutes from before durations
  are adopted as Always.
- **Notification profiles** (`aether-messaging::
  notification_profiles`, pure + unit-tested): named
  profiles, turn on now for 1h/8h/until turned off (one
  manual profile at a time), weekly schedule with day
  chips and HH:MM start/end including overnight windows
  (22:00–07:00; the masked day is the start day), allowed
  exception chats, allow-calls toggle. A chat notifies
  only when every active profile allows it.
- **Wiring**: both books persist in the encrypted store
  (`app_state` `mute_book` / `notification_profiles`),
  read-modify-write under one lock, immediate persist
  (never via Settings Save). Notify decision order:
  notifications toggle → open conversation → blocked →
  per-chat mute → active profile. Incoming-call ring is
  silenced by an active profile unless the caller is an
  allowed exception or the profile allows calls; the offer
  still waits on screen and expires as missed.
- **Schedule timezone**: wall-clock in the device's
  current local time, offset read fresh at every
  decision — Android `TimeZone.getDefault()` over JNI
  (chrono `Local` there can silently fall back to UTC),
  chrono on desktop. Travel/DST semantics and the audit
  trail: `notification-profile-timezone-travel.md`.

## Honest limits

- Group-call invites ring through the same ringtone path
  and are silenced the same way (`group_call_suppressed`:
  the group chat is the allowed-exception key, an ad-hoc
  roster invite falls back to the host's direct chat). The
  pending invite now also presents the incoming-call
  banner (group title + roster, Accept/Decline routed to
  the group invite) — before, it rang with no banner to
  answer from. A silenced invite still waits on that
  screen ringless and expires as missed, exactly like a
  silenced 1:1 offer. Device proof owed: profile on →
  group invite silent but answerable; group allowed →
  rings.
- Profile state is local-only by default and never syncs
  to peers; opt-in sync between own linked devices is in
  `notification-profile-sync.md`. Mute state syncs with
  chat organisation. Both ride encrypted backups via
  `app_state`.
- Compile/test proof is the integrated CI run (parallel
  slice contention on the shared target dir); device proof
  owed: mute a chat, profile schedule overnight, allowed
  exception, call ring silenced.
