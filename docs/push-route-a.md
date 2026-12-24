# Route A: serverless peer wake (no relay server)

Chosen route (owner, 2026-12-24): peers wake each other
directly. There is no Aether server, no relay holding
messages, and no account. Wake pings are opaque: they carry
only the sender's endpoint id and a kind
(message/call/first-contact/transfer), never message
content, names, or conversation ids.

## The three wake paths

1. **GMS WebPush (Google, no Firebase project).** The app
   registers with Play services using the raw C2DM intent
   and an on-device VAPID keypair (`GmsPushConnector` /
   `GmsPushReceiver`, RFC 8030/8291 in
   `crates/aether-push/src/gms.rs`). A peer wakes the device
   with an HTTPS POST to the FCM WebPush endpoint; Play
   services delivers to a killed app. This is the
   killed-phone path on stock Android.
2. **UnifiedPush / embedded.** With a distributor app
   installed, its capability URL is the endpoint. Without
   one, the app auto-registers a topic on the public FOSS
   instance (ntfy.sh) and holds the subscription itself
   under `PushWatchService`; `BootReceiver` re-holds it
   after reboot. The embedded subscription dies with the
   process, so it cannot wake a killed app — it covers
   no-GMS devices and backgrounded (not killed) apps.
3. **Firebase FCM (config packaged, SDK not in APK).**
   Project `aethermesh-938a2`, sender `143481012874`, app
   `com.aethermesh.p2p.qzkxvm`. Client config lives in
   `crates/aether-app/assets/google-services.json` and
   `crates/aether-app/assets/firebase.properties`.
   cargo-apk2 has no classpath/AAR support, so the Firebase
   Messaging SDK cannot be packaged today and
   `org.aether.FirebasePushService` stays inert
   (`configured-no-sdk`), never fabricating a token. When
   CI dex-injects the SDK, the same class manual-inits
   Firebase by reflection and the real token is stored via
   `PushManager::set_fcm_token`. Even then, a peer cannot
   wake over FCM without the project service-account
   credential, which a serverless app must not share — so
   FCM is not, and cannot be, the peer wake path. GMS
   WebPush is.

## Who learns which endpoint

- **Invite (owner-shared):** may carry the GMS wake
  capability (owner-approved 2026-12-24) so a first-contact
  sender can wake a killed phone before acceptance. The
  invite holder can forge/spam wake pings naming any
  sender; that is the accepted cost, bounded by receiver
  decryption + kind handling and per-peer throttles.
  Copy/show refresh the segment so a rotated token never
  leaves a dead capability in a fresh invite.
- **Public DHT record / identity record:** UnifiedPush or
  FCM endpoint only. GMS wake keys are never published
  there (`to_user_data_string` refuses GMS).
- **Username link:** push segment stripped. A cold
  username add is honestly unwakeable until the peer comes
  online or shares an invite/QR.
- **Accepted contacts:** GMS endpoint exchanged inside the
  encrypted session (endpoint-exchange frames, generation
  counter), replacing the invite copy.

## When wakes fire

Directly at queue events, independent of DHT deposit
success: direct message/media queued (including DHT off,
no session, slots full, deposit stored nowhere/failed),
group copy queued for a member, group-media deposit
queued, contact frame queued/undeposited, call offer
(call-kind, own throttle), transfer offer (transfer-kind).
First-contact deposits use the first-contact kind with its
own throttle. All throttled per peer per kind in
`PushManager`; no endpoint / FCM-only endpoint is an
honest no-op and poll cadence still covers delivery.

## Signal / Telegram comparison

Signal and Telegram wake through their own servers holding
an FCM/APNs token per device: the server knows who to wake
and when, and FCM delivery is a server-to-Google call with
the project's credential. Aether has no server, so the
credential problem is inverted: each peer must hold a
wake capability for the other. GMS WebPush gives exactly
that without a project or a server — the capability is the
subscription keys, shared invite/accepted-only. The price
is metadata: Google (GMS) or the distributor learns wake
timing, and an invite holder holds a wake capability.
Message content, sender identity inside the ping beyond
the endpoint id, and conversation metadata are never in
the ping. Signal's sealed-sender FCM ping is the closest
analogue; Aether's is peer-to-peer instead of
server-to-device.

## Firebase steps (done / remaining)

Done (browser, owner-approved): Firebase project
`AetherMesh` (`aethermesh-938a2`), Spark free plan,
Analytics off, Android app `com.aethermesh.p2p.qzkxvm`
registered, `google-services.json` downloaded and
committed to `crates/aether-app/assets/`, values mirrored
into `firebase.properties` for the manual-init path.

Remaining for a real FCM token (optional; not needed for
peer wake): CI dex injection of
`com.google.firebase:firebase-messaging` (+ Play services
tasks) into the cargo-apk2 APK, a
`FirebaseMessagingService` declaration for background
data messages, and a device test that `getToken()` returns
and `set_fcm_token` stores it. Do not commit a
service-account key anywhere; it must never ship in the
app or be shared with contacts.

## Honest limits

- Killed app + no GMS + no distributor: unwakeable until
  next launch (embedded subscription is process-bound).
- Cold username add: unwakeable (see above).
- Wake delivery is best-effort (Google/distributor
  throttling, OEM battery killers); DHT mailbox + poll
  cadence remain the delivery guarantee, wake is the
  latency optimisation.
- Settings → Messages & privacy shows the real state:
  Firebase config/SDK, GMS registration, UnifiedPush
  endpoint, Android permission, peer endpoints held, last
  wake attempt, and a local test notification (which
  proves only the local shade path).
