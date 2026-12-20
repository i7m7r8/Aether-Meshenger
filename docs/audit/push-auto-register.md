# Push auto-registration (FCM / UnifiedPush / built-in)

User directive 2026-12-20: "google fcm, বা নোটিফিকেশন অটো যেন
রেজিস্টার হয়" — Google FCM, or notifications must auto-register.

## Audit findings

1. **UnifiedPush auto-register existed but could never start on
   a phone without a distributor app.** `ensure_push_registered`
   discovered distributors and, finding none, only logged
   "install one (e.g. ntfy)". Neither test phone has one, so no
   endpoint was ever published and a closed/backgrounded app
   could not be woken for contact requests, messages, or calls.
2. **One-shot registration.** A failed REGISTER, a missing
   `NEW_ENDPOINT`, a distributor installed later, or a silent
   unregister left push dead until relaunch / manual Settings
   tap. (Supervisor with backoff + 15-minute re-check added in
   this round: `push_registration_supervisor`.)
3. **Token race.** The REGISTER broadcast was sent *before* the
   pending token was persisted in the manager; a fast
   `NEW_ENDPOINT` answer was dropped as "unknown token".
   Fixed: persist first, broadcast second.
4. **FCM proper is still impossible in this build** — see
   `aether_push::FCM_GAP`: no Firebase project /
   `google-services.json` (owner decision), token minting needs
   the Firebase SDK AAR (cargo-apk2 cannot package it), and an
   FCM v1 sender needs the recipient project's service-account
   key, which has no safe distribution story serverlessly.
   Nothing was faked: no invented project, no embedded key.

## What now auto-registers, in order

- **Google Play services (GMS WebPush, `aether-push/src/gms.rs`)**:
  the Mastodon mechanism — on-device VAPID + RFC 8291 keys, raw
  `c2dm.intent.REGISTER` to Play services, endpoint
  `https://fcm.googleapis.com/fcm/send/<token>`. No Firebase
  project, no SDK, wakes a killed app like FCM. Wake keys only
  travel inside the encrypted session to accepted contacts.
- **Installed UnifiedPush distributor** (ntfy, NextPush, …):
  discovered and registered automatically, re-registered on
  start, healed by the supervisor.
- **Built-in fallback (`aether-push/src/embedded.rs`)**: when no
  distributor exists, the app generates a 244-bit topic on the
  public FOSS instance `ntfy.sh`, publishes
  `https://ntfy.sh/aether-<topic>` like a UnifiedPush endpoint
  (peer wake POSTs work unchanged), holds a streaming
  subscription with reconnect backoff + `since=` replay of
  cached pings, and holds a low-importance `specialUse`
  foreground service (`PushWatchService`) so Android does not
  freeze the subscription. Received pings go through the exact
  distributor-MESSAGE gate (token, accepted-contact/bootstrap
  rules, `WakeFetch`). This is the contact-request bootstrap
  path on a phone with neither GMS keys shared yet nor a
  distributor.

Notifications permission is already requested at startup
(`POST_NOTIFICATIONS` is the only startup runtime permission)
and re-asked when the toggle is turned on.

## Honest limits

- Force-stop still stops everything until next launch; cached
  embedded pings replay via `since=`, and the DHT mailbox is
  the durable copy. GMS/UP wakes survive process death, not
  force-stop (nothing does).
- `ntfy.sh` anonymous rate limits apply to the fallback;
  sender-side wake throttling keeps normal use far below them.
  The topic is a capability URL: stored encrypted, never
  logged, status text never shows it.
- The foreground hold shows a persistent low-importance
  notification while the fallback is active — the visible cost
  of staying reachable without FCM/distributor, same trade as
  Signal's websocket mode. It stops when a real distributor
  takes over or notifications are turned off.
- Device proof still owed: fresh install, no distributor app,
  notifications allowed → Settings push status shows
  auto-registered; second phone contact request / message /
  call wakes the first while backgrounded and after recents
  swipe; airplane-mode toggle heals without restart.
