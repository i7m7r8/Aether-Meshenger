# GMS-based push (auto-register, no manual setup)

User directive 2026-12-20 21:42 +06: "google fcm, বা নোটিফিকেশন অটো যেন
রেজিস্টার হয়" then "gms based notification".

## Mechanism (real, no Firebase project/SDK)

WebPush over Google Play services — the Mastodon Android approach:

1. On-device VAPID P-256 keypair + RFC 8291 subscription keys/auth
   generated automatically (`crates/aether-push/src/gms.rs`, persisted in
   encrypted push state). No account, no google-services.json, no setup.
2. `GmsPushConnector.register` sends raw
   `com.google.android.c2dm.intent.REGISTER` to `com.google.android.gms`
   with `sender` = VAPID public key, `subtype` = `wp:<uuid>`, identity
   PendingIntent. Supervisor re-registers every round until token, then
   periodically (token rotation heals).
3. `GmsPushReceiver` (exported, `c2dm.permission.SEND` signature
   permission) receives `REGISTRATION` (token/error) and `RECEIVE`
   (`rawData` = RFC 8291 aes128gcm body) — wakes a dead process like FCM.
   Cold events queue via pending-actions (`gms_token`/`gms_error`/
   `gms_message`) and replay at start. Cold message wake posts a generic
   "New message" notification; call wake (RFC 8030 `Topic: aether-call`,
   surfaced as `collapse_key`) raises via WakeService, rate-limited.
4. Sender: RFC 8030 POST to `https://fcm.googleapis.com/fcm/send/<token>`
   with VAPID ES256 Authorization, aes128gcm-encrypted WakePing
   (sender endpoint id only), TTL/Urgency/Topic headers. Same throttle
   and accepted-contact/bootstrap gate as UnifiedPush (`handle_wake_ping`).

## Credential boundary

GMS endpoint carries wake keys (VAPID private + subscription auth), so
`PushEndpoint::Gms` refuses public carriers: `to_user_data_string` /
`to_invite_segment` return None (never DHT record / invite). It travels
only inside the encrypted session to accepted contacts
(`our_gms_push_endpoint`) and the local encrypted contact record
(`to_contact_string`/`from_contact_str`). Leaked key = wake-spam to one
device; rotate by re-registering. Pre-accept contact-request wake cannot
use GMS (requester lacks keys) — DHT mailbox poll + UnifiedPush/embedded
remain that bootstrap. Google sees push timing/metadata; payload is
encrypted to keys Google does not hold.

## Still needed (integrator / other slices)

- Session exchange of `our_gms_push_endpoint` to accepted contacts
  (endpoint-exchange slice) — until then peers cannot learn GMS keys.
- Device proof on two phones: token issuance, killed-app message wake,
  call wake raise, Topic->collapse_key surfacing on the user's ROM.
