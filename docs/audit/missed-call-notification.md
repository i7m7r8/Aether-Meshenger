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

While locked (app PIN lock engaged or due past the relock
timeout) — fixed after audit found Call back / Message
still offered, then silently dropped on tap while the Java
receiver cancelled the shade entry:

- Post time: action-less, like a message notification
  without Reply (`allow_actions` on `MissedCallRequest`,
  mirroring `allow_reply`); tap opens the app onto the PIN
  pad. Device-locked actions still require keyguard
  authentication first (API 31+ `setAuthenticationRequired`).
- Tap time (lock engaged after posting, or a dead-process
  action replayed into a locked cold start): Call back /
  Message refusals repost the notification in place,
  action-less and silent, body "Unlock AetherMesh first"
  EN/BN — never dial/open behind the pad, never deferred
  past a later unlock. The missed record stays unseen.
- The Java receiver / open activity no longer cancel
  missed-call notifications, and the notification is not
  auto-cancel: Rust cancels on every settle path (Calls
  tab, call back, message, clear history, completed call),
  so a refused locked tap leaves the entry in the shade
  until the user unlocks and taps again. Swipe-dismiss
  still works. After unlocking, the reposted action-less
  notice's tap opens the Calls tab (call-back there uses
  the recorded media kind); actions return on the next
  missed-call post.

Conversation notifications follow the same rule (fixed
after a locked tap vanished with nothing opened): the
child + group-summary notifications are not auto-cancel
for a real conversation and `NotificationOpenActivity`
no longer cancels them — Rust refuses the open behind the
PIN pad and cancels only when the chat actually opens,
is marked read / replied to, or no longer exists. The
plain no-conversation notice (contact requests) keeps
auto-cancel, as there is no chat for Rust to settle.

Device proof still owed: missed while backgrounded, Call
back / Message from the shade, tap-to-Calls, profile/mute
suppression, BN labels, and the locked flows above (locked
post has no actions; locked tap keeps the entry and lands
on the PIN pad; unlock + tap opens Calls).
