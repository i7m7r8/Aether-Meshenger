# Unread-chat reminder timer

Signal / Telegram "remind me later" for a chat: long-press
a chat row, pick 15 minutes / 1 hour / 3 hours /
tomorrow in the chat sheet. The chat is marked unread
(badge syncs to own devices like any mark-as-unread)
and a timer is recorded in the encrypted store. A clock
icon + remaining-time label ("Reminder in 45m" /
"আরও ৪৫ মিনিট পরে মনে করিয়ে দেবে" shape, EN/BN) shows
on the chat row and in TalkBack's row label; reopening
the sheet shows the live timer with a cancel row
instead of the preset chips.

## Firing

- The node housekeeping tick checks due timers
  (throttled to 10 s; shortest preset is 15 minutes).
- A due timer posts a dedicated **Reminder**
  notification: own Android channel ("Reminders",
  heads-up), own tag/id per conversation, category
  reminder — never merged into the chat's message
  notification, so it alerts even when that is already
  in the shade. Title is the chat name, body is the
  generic "Reminder: unread chat" /
  "মনে করিয়ে দিচ্ছি: অপঠিত চ্যাট" — never message
  content. No shade actions, so the screen lock is
  never bypassed; tapping opens the chat (or the PIN
  pad). Opening / reading the chat cancels the fired
  notification along with the message one.
- Reading the chat first cancels the timer: open,
  mark-as-read, shade mark-read, or a sibling read
  arriving via read-state sync. A due timer whose
  badge is already clear, or whose chat is open in
  the foreground, settles silently.
- An explicit reminder is **not** silenced by a
  per-chat mute or a notification profile — the user
  asked for this one by name. It does respect the
  global notifications toggle (firing waits catch-up
  style until notifications are back on) and a peer
  blocked since the timer was set (timer dropped).

## Sync

The book (`aether_messaging::unread_reminders`) syncs
between own linked devices as `SyncUnreadReminders`
(ratchet-sealed, own signed-list devices only on
receipt, capability `unread_reminder_sync`), including
the link-approval snapshot. Entries are canonical-keyed
(`direct:<peer>` / `group:<id>` / `channel:<id>` /
`saved:self`) and merge per conversation
last-writer-wins with cancel tombstones, so a stale
snapshot cannot resurrect a reminder already read past
or cancelled, and same-millisecond conflicts converge
(cancel beats live). Firing is device-local: each
device holding the entry notifies once (local
fired-marker), and the entry stays live until a read
or cancel tombstones it, so one device firing never
silences a sibling that was offline at the due time.
A timer for a chat this device does not have yet is
kept and fires when the row lands.

## Honest limits

- No OS alarm: the timer fires while the app process
  lives, and overdue timers catch up on the next
  launch. A 1-hour reminder with the app killed for
  3 hours notifies on reopen, not at the due minute.
- Presets only (15m/1h/3h/tomorrow); the book itself
  accepts any due time, so a custom-time picker is a
  UI addition, not a protocol change.
- One timer per chat; picking a new preset replaces
  it. No repeat/snooze-from-notification.
- Sync is best-effort live fan-out plus the
  link-approval snapshot; no DHT mailbox deposit.

## Verification

Core tests: cancel tombstone beats stale live
snapshot, merge idempotent + convergent
(same-millisecond cancel wins), due list
live-only/earliest-first, validation (bad key /
duplicate / zero due), preset due times. Integrated
compile/test and device proof are the integrator's /
two-phone run: set 15m on a read chat (badge appears
both phones, clock label EN/BN), read before due (no
notification either phone), let it fire (Reminder
notification, tap opens chat, shade clears), muted
chat still reminds, notifications off waits then
catches up, cancel row, BN sheet at 360px.
