# Privacy settings linked-device sync

Date: 2026-12-19

## Audit finding

Every privacy choice was per-device. Turning read
receipts, typing indicators, presence/story visibility,
metadata stripping, attachment renaming, cover traffic,
clipboard auto-clear or always-relay off/on on the phone
left a linked tablet on the old value — still sending
receipts/typing/presence, still attaching EXIF and real
file names, or still dialling calls direct and exposing
the identity's IP after the user had chosen relay-only.

## What syncs

`LinkedDeviceFrame::SyncPrivacySettings` (capability
`privacy_settings_sync`), ratchet-sealed, own signed-list
devices only on receipt, last-writer-wins by a persisted
millis stamp, never echoed:

- read receipts, typing indicators
- presence privacy, story privacy, story view receipts
- username discovery privacy (not the username itself)
- strip media metadata, rename attachments
- cover-traffic level, clipboard auto-clear delay
- always-relay calls, screenshot block, incognito keyboard

Sent on every local change (each Settings callback,
story privacy/receipts, username privacy, and the Save
form, which also carries read/typing/always-relay) and on
link approval, so a newly linked device starts with the
choices already made instead of weaker defaults. The
approval snapshot carries the stored stamp, so it cannot
overwrite a newer change made on the sibling; a pre-sync
snapshot (stamp 0) lands only on a device that has never
synced.

Receivers validate the exact shape (unknown enum/range
values refuse the whole snapshot — never a silent map to
a weaker choice), refuse stamps more than 24h in the
future (one wrong-clock sibling must not poison
last-writer-wins), persist into `SettingsRecord` +
encrypted `ExtraSettings` keeping every non-privacy field
as-is, and apply live side effects exactly like flipping
the toggles locally: clipboard delay reschedules a pending
clear, presence re-announces (offline when hidden),
typing-off sends one final stopped frame and clears
recorded peer typing, FLAG_SECURE / incognito keyboard
apply on the UI thread, and every owned Settings control
repaints.

## Deliberately device-local

- App lock enable/timeout/biometric: the PIN verifier
  never leaves its device; syncing "lock on" to a device
  with no PIN would lock the user out.
- Notifications / push registration: per-device OS state.
- DHT/STUN/relay/TURN configuration and TURN credentials:
  network consent and secrets stay where they were
  entered. Always-relay itself syncs, so a sibling without
  TURN fails closed instead of dialling direct.
- Peer-relay volunteering / peer-help consent: battery and
  bandwidth consent is per device.
- Language/theme/font scale/reduced motion, media quality,
  auto-delete, keep-chats-archived: presentation/storage,
  not privacy choices.
- The username itself and display name: identity profile,
  a separate sync concern; only username discovery privacy
  syncs here.

## Verification / honest limits

- Core shape validation unit-tested in
  `privacy_settings_app` (valid snapshot, unknown
  presence/story/username values, cover-traffic and
  clipboard range refusal, "never clear" stays valid).
- Feature guard pass; capability + manifest baselines
  updated with the guard tools.
- Integrated compile/test not proven locally (parallel
  build-lock contention); integrator fmt/clippy
  `-D warnings`/workspace test + manual CI is the verdict,
  especially Slint generated setters
  (`set_turn_relay_only`, `set_cover_traffic`, …) and the
  `crate::` root helper visibility from the new module.
- Sync is best-effort live fan-out: a device offline for
  every change catches up on the next change or link
  approval snapshot; there is no server archive and no
  DHT mailbox deposit for this frame yet. Clock skew
  between own devices can pick the wrong winner inside
  the skew window (future stamps beyond 24h are refused).
- Device proof owed: phone turns read receipts + presence
  hidden + always-relay on → tablet applies all three
  (seen ticks gone, offline heartbeat, relay-only call
  fails closed without TURN); tablet changes story
  privacy → phone applies; new link starts with current
  choices; peer-sent frame dropped; BN Settings repaint.
