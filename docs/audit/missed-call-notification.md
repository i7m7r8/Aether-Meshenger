# Missed-call notification + callback (Signal style)

Audit finding: missed calls were recorded in history with the
Calls-tab badge and in-tab call-back, but no system
notification was ever posted — a call missed while the app was
backgrounded was invisible until the user opened the app.

Implemented:

- `calls_app::finish` / `record_busy_missed` post the
  notification exactly when a missed record lands (busy
  auto-decline included, deduped by call id); declined /
  completed / no-answer never notify. Completing a call with
  that peer/group cancels the earlier missed notification.
- One notification per caller/group, replaced in place with
  the unseen count ("3 missed calls" body, EN/BN labels), on its own "Missed calls" channel,
  `CATEGORY_CALL`, lock-screen private.
- Actions: **Call back** (redials same media kind; group
  restarts the group call) and **Message** (opens the chat).
  Tap opens the Calls tab and marks missed seen. Opening the
  tab, clearing history, deleting the last unseen record, or
  calling back from the tab cancels the notification.
- Suppression matches the ring: notifications toggle off,
  blocked caller, muted chat, or an active notification
  profile (allowed exceptions still notify).
- Dead-process actions queue in the pending-actions file and
  replay on start (callback/message); a cold-start tap
  carries the open-Calls extra. Desktop `notify-send` shows
  the notification replaced per caller; it cannot offer a
  Call-back action (no D-Bus listener) — not faked.

Device proof still owed: missed while backgrounded, Call
back / Message from the shade, tap-to-Calls, profile/mute
suppression, BN labels.
