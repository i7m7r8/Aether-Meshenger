# Notification system audit — gaps fixed

Audit of the whole local-notification path (message, group/channel,
poll, contact request, SOS, geofence, missed call, ongoing call,
shade Reply/Mark-read/Call-back/Message, tap-to-open, pending
actions, ringtone, Android permission/channels, desktop
`notify-send`). Solo push: none — coordinator integrates.

## Gaps found and fixed

1. **Backgrounded open chat never notified.** `notify_for_incoming_message`
   suppressed when `current_conversation` matched, but that stays set
   after backgrounding the app from inside a chat — every later
   message in that chat was silently un-notified. Suppression now
   also requires `app_in_foreground()`.
2. **Notify/cancel reordering.** Every notify/cancel spawned its own
   thread; a cancel issued after a notify (chat opened right after a
   message landed) could run first and the stale notification
   reappeared. `PushManager` now applies all notification operations
   in call order on one serial worker (panic-isolated), with an
   ordering test (50× notify→cancel).
3. **Kind collisions.** Contact requests, SOS alerts and geofence
   alerts reused the message notification's tag/channel/group for the
   same (or empty) conversation and silently replaced it; cancelling
   the chat cancelled the alert. New `NotificationKind`
   (Message/ContactRequest/Sos/Geofence) with distinct tags, ids,
   channels and categories; only messages group under the summary.
   SOS gets its own high-importance channel and desktop
   `--urgency=critical`; contact-request tap opens the app (accept
   lives in Contacts) instead of the unaccepted chat.
4. **No heads-up.** Message/missed-call channels were created
   `IMPORTANCE_DEFAULT`. A v2 `IMPORTANCE_HIGH` channel now migrates
   in only while the legacy channel still sits at the app-chosen
   default; a user-changed importance keeps the legacy channel and
   setting.
5. **Orphan/stale group summary.** The summary only named the most
   recent conversation and survived swipe-dismissing the last child.
   It is now rebuilt from the children actually in the shade (titles
   + total unread), child dismiss cleans it via a delete intent, and
   summary dismiss clears the group. Dismissing is not marking read.
6. **Permission-off reported healthy.** `areNotificationsEnabled`
   existed in Java but nothing called it. Settings push status now
   warns (EN/BN) when Android permission is denied or any aether
   channel is switched off.
7. **Vibrate mode = silent miss.** `playRingtone` refused in vibrate
   mode and nothing vibrated. It now runs a repeating vibration
   pattern (new normal `VIBRATE` permission, manifest + Cargo +
   `android.rs` lists in sync), stopped by the same `stopRingtone`.
8. **Pending shade actions never expired / raced.** Queued
   reply/mark-read/call-back actions had no timestamp (a reply typed
   days earlier would send itself on a later launch), no fsync, and
   queue/consume could interleave. Lines now carry a timestamp,
   actions older than 24 h are dropped, appends fsync, and both sides
   hold one lock. Old 3-field lines still parse.
9. **Lock-screen sender leak.** Notifications now carry a redacted
   public version (`AetherMesh` + generic body, never the sender
   name) on message/contact/SOS/geofence/missed-call.
10. **Ongoing-call notification was a dead end.** `CallService` now
    sets a tap-to-return intent, `CATEGORY_CALL`, private visibility
    and `onlyAlertOnce`.
11. **Incoming call had no full-screen / CallStyle surface.** A
    backgrounded ring was ringtone/vibration only; answering meant
    finding and opening the app. Now a ringing 1:1 or group call
    posts one `CallStyle` notification (API 31+; plain Answer /
    Decline actions below) with a full-screen intent to a dedicated
    `IncomingCallActivity` that shows only the ringing call over the
    keyguard — never the chats, and no caller name while the
    keyguard is locked. `USE_FULL_SCREEN_INTENT` is declared
    (manifest + Cargo + `android.rs` lists in sync); the channel is
    sound/vibration-free so the ringtone's silent/vibrate-mode
    handling is not doubled. Rust syncs the notification from call
    state on ring start and every node poll
    (`sync_incoming_call_notification`): it posts only while
    backgrounded, and the same suppression that silenced the ring
    (toggle, blocked, notification profile) suppresses the
    takeover. Answer / Decline carry the caller/group id and the
    handler refuses a stale tap aimed at a call that already
    settled and was replaced; while the app PIN lock is engaged
    the post is action-less ("unlock first") and a refused tap
    reposts that form. Android 14+ may withhold the full-screen
    grant: the call then still posts as a heads-up CallStyle
    notification, and Settings push status says so with the
    Settings path (EN/BN) instead of promising a full screen.

12. **Android 14 call-notification permission audit.** The
    full-screen surface above existed, but its permission
    repair path did not: Settings text sent the user to
    "Apps → AetherMesh → Notifications", which never reaches
    the Android 14+ full-screen grant (Special app access →
    Manage full screen intents), and a permanently denied
    `POST_NOTIFICATIONS` shows no runtime dialog to re-ask
    with. Settings now shows the exact repair button for the
    grant that is actually missing — notification settings
    (`ACTION_APP_NOTIFICATION_SETTINGS`) or the per-app
    full-screen page (`ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT`,
    API 34+, OEM fallback to notification settings) — EN/BN,
    only while needed. Two status lies fixed with it:
    `areNotificationsEnabled` checked the deleted legacy
    channels alongside the active v2 ones (a silenced legacy
    channel reported notifications off while the active
    channel alerted), and an Incoming-calls channel lowered
    below high importance reported healthy while a ringing
    call could neither peek nor take over the screen — now
    its own warning + repair button. The same audit found
    `CallService` always claiming the microphone|camera
    foreground-service types: Android 14+ verifies the
    runtime permission behind every claimed type, so an
    audio call on a phone where CAMERA was never granted
    threw `SecurityException` in the service. The type now
    matches the call (microphone only for audio), a refused
    camera claim retries microphone-only, and a fully
    refused promotion stops the service instead of crashing
    the process. Group calls never started the service at
    all (backgrounded group call = mic/camera cut, no
    ongoing notification); hosting and joining now start
    it, and the no-member-reached path stops it.
    `MODIFY_AUDIO_SETTINGS` was in the manifest but missing
    from the Cargo mirror and the Rust permission lists;
    `USE_BIOMETRIC` was missing from the Rust lists — all
    three now agree.

## Already sound (verified, unchanged)

- Generic body only, never message content; `VISIBILITY_PRIVATE`.
- Mute / notification profiles / blocked / toggle suppression for
  messages, missed calls and geofence; SOS bypasses mute/profiles by
  design, blocked dropped.
- PIN-lock shade-action refusal + action-less "unlock first" repost;
  API 31+ `setAuthenticationRequired` on actions.
- Flood-guard silent coalescing; per-conversation replacement;
  missed-call Call-back/Message; cold-start tap/pending replay.

## Honest remaining limits

- **Incoming-call full screen is device-unproven** (below), and on
  Android 14+ it depends on the per-app full-screen grant: without
  it the ringing call is a heads-up CallStyle notification only.
  Desktop has no call surface (`notify-send` fallback, and the app
  only posts while backgrounded, which desktop never reports).
  Call-waiting (second caller over a live call) still banners
  in-app only, by design — no ring, no full screen over a live
  call.
- Channel names are English (Android channel naming is set at
  creation; labels inside notifications are EN/BN from Rust).
- Desktop: `notify-send` only, no Reply action (no D-Bus listener);
  macOS/Windows no backend.
- Compile/test: Java compiles against android-36 `android.jar`
  (`javac` clean, deprecation notes only). Rust `cargo test
  -p aether-push` blocked on the shared build-directory lock from
  parallel agents (240 s timeout, no compiler output) — integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is the verdict,
  especially the JNI signature change
  (`showConversationNotification` gained the trailing `int kind`).
- Device proof owed: background-from-chat message alerts; heads-up
  peek; SOS/contact/geofence not replacing a message notification;
  summary accuracy with 2+ unread chats and after swipe-dismiss;
  vibrate-mode incoming call; permission-denied Settings warning;
  incoming call with the app backgrounded (heads-up Answer /
  Decline), screen off / keyguard locked (full screen, no caller
  name, answer without unlocking, decline), group invite the
  same, PIN-locked ring (action-less, unlock-first, no answer
  around the pad), caller hangup / expiry taking the full screen
  down, Android 14+ with the full-screen grant withheld
  (heads-up only + Settings warning + repair button opening
  the grant page, grant then taking effect), permanently
  denied POST_NOTIFICATIONS (repair button, re-grant),
  Incoming-calls channel lowered below Urgent (warning +
  repair), audio call with CAMERA never granted (service
  promotes microphone-only, no crash), group call
  backgrounded (ongoing notification, audio continues),
  BN labels at 360px.
