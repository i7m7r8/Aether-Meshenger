# External handoffs privacy audit — all paths

Slice, 2026-12-19. No solo push; integrator owns integrated
fmt/clippy/test + manual CI verdict. Three parallel read-only
audits (network egress / OS-other-app / peer-visible-UI), then
fixes below in the working tree. Prior slices already covered:
Open/Share/Save consent sheet, metadata strip + attachment
rename, sensitive clipboard marking, QR screenshot warnings
(`qr-share-honesty.md`, `system-viewer-privacy.md`,
`attachment-filename-privacy.md`).

## Verified clean (no handoff exists)

- No link-preview/unfurl fetch; message URLs never fetched.
  No tel:/mailto:/geo:/maps intents. No third-party GIF/sticker/
  avatar fetch (bundled/local). Translation is a bundled
  dictionary, voice chapters are waveform analysis — no cloud
  ASR, no platform recogniser.
- No share-target/deep-link intent filters; other apps cannot
  share into Aether. No print, save-to-gallery, diagnostics
  export, crash reporting, telemetry, ads. (Chat export was
  added later as an explicit, warned, privacy-shaped
  transcript — see `chat-export-privacy.md`.)
- `allowBackup=false`, `debuggable=false`, cleartext off.
  Notifications carry sender/group name + generic body, never
  message text; `VISIBILITY_PRIVATE` on Android.
- Only hardcoded external hosts: 4 DHT bootstrap, 3 STUN,
  `api.github.com`/`github.com` (updates), dead-code FCM URLs
  (never auto-woken). Sole User-Agent is version-free
  `aether-update-client`.

## Fixed in this slice

1. **Presence/story audience leaked to pending requesters.**
   `peer_is_accepted_contact` accepted any non-blocked contact
   row; a row is created on incoming request before accept, so
   strangers got presence heartbeats + stories while UI said
   "accepted contacts". Now: accepted in book, or legacy row
   with no book entry; pending/declined/blocked overrides.
   (`contact_presence.rs`, `stories_app.rs`)
2. **Decline was actively signalled** with exact timing. Now
   silent (local tombstone only), like Signal.
3. **Live location defaulted to Exact** while the note claimed
   exact position never leaves the device. Default is now
   Area ~500m; note rewritten EN+BN (Exact = explicit opt-in
   sending full GPS to the chat).
4. **Capability frame leaked exact app version** (fingerprint
   for targeted old-version exploits). Now major.minor only.
5. **Custom relay allowed cleartext `http://`** to public
   hosts (endpoint id/IP/timing visible to observers). Now
   https-only except loopback.
6. **SOS notification body carried the free-text note** into
   shade/wearable/desktop argv. Now generic kind label only;
   note + location stay in-app. SOS note EN+BN now states
   name/note/exact location may reach strangers up to 3 hops.
7. **Linked-device list broadcast to every known peer**
   (device inventory + last-active, incl. pending requesters).
   Now own devices + accepted contacts only.
8. **Push wake client followed redirects** to a peer-supplied
   endpoint (LAN bounce). Redirects disabled.
9. **Backup passphrase minimum 8** for a file that lands in
   Downloads containing identity + all chats. Now 12; note
   EN+BN states Downloads destination + passphrase is the only
   protection.
10. **Startup permission overreach**: camera, mic and
    READ_MEDIA_* were requested at first launch although
    picking is SAF (no library permission needed) and
    camera/mic are call-time. Startup now asks only
    notifications + (API 37+) local network; camera/mic are
    requested on demand at call/QR-scan/voice-note tap.
11. **FileProvider served any file under filesDir** (store,
    `store-key.bin`, identity) if a URI+grant were ever
    issued, and its `AUTHORITY` constant disagreed with the
    manifest. Now allowlisted media/export subdirectories
    only; authority corrected.
12. **Plaintext handoff residue never deleted**: stripped
    share copies, proof/whiteboard/GPX exports accumulated
    forever, surviving message deletion/disappearing timers.
    Startup sweep deletes copies older than 1 hour.
13. **Default-on third-party contacts were denied in copy.**
    DHT-mode bind STUN probe (Google+Cloudflare at every
    launch) and GitHub update check at launch existed while
    UI/README said "STUN strictly opt-in / no update checks".
    Disclosure corrected everywhere EN+BN: STUN note, about
    note, DHT notice (now also: LAN addresses + push endpoint
    in the public record, ~15-min republish), update note,
    README, ARCHITECTURE, and `network_endpoint_inventory`
    (default row now names STUN hosts, GitHub, mDNS broadcast,
    UnifiedPush distributor; test updated).
14. **Unwarned bearer clipboard copies**: channel join link
    (join secret) and username link (full invite) copied with
    no warning. New EN+BN `bearer-clipboard-note` shown beside
    both copy buttons.
15. **Partial-disclosure notes completed EN+BN**: rich typing
    actions (recording/sending photo/file/sticker/GIF, group
    fan-out), read/viewed/played times + delivered arrival
    time, invite QR contents (endpoint id, direct IPs,
    fingerprint, push endpoint, reusable), ephemeral-room
    scanner learns permanent endpoint/fingerprint, push
    distributor learns who-woke-whom/when + sender name in
    notifications.
16. **Notification Reply/Mark-read/Call-back bypassed app
    lock** (fixed in a follow-up slice): anyone holding the
    unlocked phone could send as the user from the shade
    while the PIN lock was on. Now every shade action
    (Reply, Mark as read, Call back, Message, tap-to-open,
    Open calls — live, cold-start replay, and launch extra
    alike) is refused in Rust while the lock is engaged or
    due past the relock timeout, engaging the lock in the
    due case; refused actions are dropped, never deferred
    past a later unlock, and Reply/Mark-read refusals
    repost an action-less "Unlock AetherMesh first" notice
    (EN/BN). Notifications posted while locked carry no
    Reply/Mark-read actions, and shade actions require
    device authentication on API 31+. Inside the relock
    grace period actions still work, like reopening the
    app. (`app_lock.rs`, `app_lock_app.rs`, `push.rs`,
    `PushNotifications.java`, `NotificationActionReceiver.java`)

## Remaining gaps (documented, not fixed here)

- **Keyboard may learn passphrases** — largely fixed:
  incognito keyboard now defaults **on** (serde default,
  `ExtraSettings::default`, Slint property; Settings note
  EN+BN says so), and the unlock passphrase is always typed
  incognito regardless of the toggle (`wire_unlock_flow`
  installs the anchor before the first keyboard session —
  the toggle itself lives in the encrypted store and cannot
  be read before unlock; `init_app` re-applies the user's
  choice after). Remaining: an existing install with a
  persisted `incognito_keyboard: false` keeps that choice
  for non-unlock fields (identity/backup passphrase, PINs)
  until the user flips the toggle — not silently overridden;
  and keyboards that ignore
  `IME_FLAG_NO_PERSONALIZED_LEARNING` still learn, as the
  Settings note says.
- **Group/channel roster visibility**: every member/subscriber
  receives the full peer-id roster (owner/admins included);
  strangers can contact/DHT-lookup each other outside the
  group. No UI disclosure yet; long-term per-group
  pseudonymous ids. High (disclosure copy still owed).
- **mDNS broadcasts endpoint id + identity fingerprint** to
  the whole LAN, always on, no toggle; presence "Nobody" does
  not gate it. Now disclosed in about note; toggle owed.
- **Rendezvous infohashes are fingerprint-derived**: anyone
  who learned the fingerprint (invite/mDNS) can watch
  IP/online timing forever. Secret-flavour hashes owed.
- **DHT record** still publishes LAN/CGNAT addresses + push
  capability URL (now disclosed); trimming private addresses
  would lose same-LAN DHT dialling when mDNS is blocked —
  owner decision.
- **Update check has no opt-out** and its 6h throttle is
  in-memory (resets every launch). Persist throttle + toggle
  owed; disclosure fixed here.
- ~~**Clipboard auto-clear** absent~~ — fixed: every copy
  clears-if-unchanged after 60 s, see
  `clipboard-auto-clear.md`. Desktop still has no
  sensitive marking (no platform equivalent).
- **Whiteboard Share/Save and equivocation Share bypass the
  external-handoff consent sheet** (direct tap). Route
  through the same BottomSheet staging.
- **Forward attribution**: `ForwardInfo` carries original
  sender name + send time to the new conversation; forwarder
  is not warned. Warning / forward-without-attribution owed.
- **Logging**: full peer/conversation ids, display names, LAN
  and reflexive IPs reach logcat/stderr. Truncate ids, drop
  IPs/names to debug.
- **FLAG_SECURE defaults off** and is not forced while
  app-locked; recents thumbnail can show chats.
- **Desktop `notify-send` argv** exposes sender/group title
  via `/proc/<pid>/cmdline`; D-Bus transient notification
  owed.
- Pending notification-action replies are base64 plaintext in
  app-private storage with no expiry; push token in plaintext
  SharedPreferences. Encrypt/expire owed.
- n0 relay preset also publishes/resolves via n0 DNS
  (`iroh.link`), undisclosed, and binds without the identity
  key (ephemeral endpoint id). Minimal preset + key owed.
- Story view receipts have no reciprocity; channel join link
  has no expiry; proof-export desktop writes the file before
  saying sharing is unavailable.

## Verification

Unit tests added: capability version coarsening, cleartext
relay refusal. Inventory + permission SDK tests updated.
Integrated compile/test not locally proven at write time
(parallel-agent build-lock contention, as with other slices);
integrator: fmt/clippy `-D warnings`/workspace test + Slint
compile (new `bearer-clipboard-note`, location default) +
Android cross-check (permission request JNI, FileProvider
Java). Device proof owed: pending requester receives no
presence/story, decline is silent, location defaults to
Area, first launch asks only notifications (+local network
on API 37), call/QR/voice-note prompts on demand, share copy
swept after 1h, backup rejects <12-char passphrase.
