# Outline icon set (Signal-style, own assets)

- 47 hand-drawn generic outline SVGs in `crates/aether-app/ui/icons/`
  (24px grid, 1.8 stroke, round caps/joins; no Signal assets copied).
- `ui/icons.slint`: `Icon { name, size, tint }` — one asset serves
  light/dark/active/disabled via `colorize`.
- Replaced every text/emoji glyph icon in chrome: compose, search,
  story plus, verified shield (chat row, menu, profile, badge),
  back, phone/video header, more-v/more-h, menu rows, pin, close,
  live location, forwarded, voice/video play-pause, video-note
  placeholder, poll header + radio circles, message action pills
  (reply/react/edit/delete/forward/pin), GPS button, attach tray
  (file/GIF/sticker/timer/note/live/scheduled/poll), composer
  plus/smile/mic/send/stop, back buttons, member check, call e2e
  lock, CallButton (phone/phone-down/mic/mic-off/video/video-off/
  monitor/speaker/earpiece), bottom nav (chat/user/users/settings),
  story close/prev/next, SeenTicks (clock/check/check-double/eye/
  alert). `CallButton`/`NavItem` property renamed `glyph` -> `icon`;
  `ActionRow` gained optional leading `icon`.
- Emoji remain only as message content: reactions, emoji picker,
  quick-emoji sets, stickers. Brand "æ" avatar placeholder kept
  (initial-letter avatar, Signal-style). Arrow in the Android
  Settings prose instruction kept as text.
- Strings: emoji prefixes stripped from attach/GPS/forwarded
  strings; added EN+BN `poll-closed-label`, `poll-open-label`,
  `video-note-label` (poll header was hardcoded English before).
- Unused-but-in-set assets for upcoming surfaces: archive, camera, qr.
- Verification: SVG XML parses (47/47), brace balance, every used
  icon name exists, glyph audit clean outside emoji content.
  `cargo check -p aether-app` could not complete locally — parallel
  agents held the package-cache/build-directory locks for the full
  280s + 240s timeouts with zero compiler output. Integrator must
  confirm Slint compile (icons.slint ternary `@image-url` chain,
  `Icon` in layouts) in the integrated fmt/clippy/test + CI run.
  No solo push made.
