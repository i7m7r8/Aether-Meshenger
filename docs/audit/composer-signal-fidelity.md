# Composer Signal-fidelity audit (2026-12-19)

Scope: chat composer row in `crates/aether-app/ui/app.slint`,
`strings.slint`, draft/send wiring in `lib.rs` /
`translate_app.rs`. Own code/assets; Aether extras (attach tray,
dictionary chips, view-once) kept — nothing removed.

## Deviations found and fixed
- Single-line fixed 48px field -> Signal multiline pill:
  `single-line: false`, word wrap, height grows with wrapped
  lines (`message-field.preferred-height + 28px`, clamped
  48-140px, animated), then the field scrolls internally.
  Corner radius relaxes 24px -> 18px once multiline. Enter now
  inserts a newline; only the send circle sends (the old
  `accepted` send is gone).
- Emoji button sat outside the pill on the right -> inside the
  pill on the left, bottom-aligned as the pill grows (Signal
  layout). Frees 44px of row width at 360px.
- No quick camera -> camera icon inside the pill on the right
  while there is nothing to send (existing `pick-media` path),
  hidden once real text exists, like Signal.
- Whitespace-only draft offered Send and sent spaces -> new
  `composer-sendable` state (non-whitespace only), kept in step
  by Rust on every edit and every programmatic load (draft
  restore, edit, scheduled edit, dictionary-chip apply, send
  clear). Whitespace keeps the mic/camera row; `send_text_message`
  also refuses whitespace-only as a guard for non-UI paths.
- Attach `+` now rotates to an x while the tray is open
  (animated), and `+` / mic-send circle stay bottom-aligned
  while the pill grows (`cross-axis-alignment: end`).
- Hint "Message…" -> "Aether message" / "Aether বার্তা"
  (Signal's "Signal message" pattern). New EN+BN camera
  accessible label.

## Remaining deviations (honest, not faked)
- Mic/send stays a blue circle outside the pill (Signal puts
  mic/camera plain inside and the send circle at the pill's
  right end); kept for the 48px touch target and voice-stop
  state. Camera opens the media picker, not an in-app camera.
- Emoji tray is still the 6-emoji row, not Signal's full
  emoji/sticker/GIF sheet (sticker/GIF live in the attach tray).
- No Ctrl+Enter-to-send on desktop, no mention (@) autocomplete
  popover, no link-preview card above the composer.
- Compile/device proof owed: integrated fmt/clippy/test + CI
  (local `cargo check -p aether-app` timed out on parallel-agent
  build-lock contention, no compiler output), then owner phone
  test — multiline growth to the 140px cap, 360px width with
  camera visible, whitespace-only mic row, BN hint.
