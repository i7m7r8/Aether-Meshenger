# Signal UI fidelity audit (2026-12-19)

Scope: `crates/aether-app/ui/{app,theme,components,strings}.slint`.
Layout/visual fidelity to Signal Messenger; own code/assets, Aether
name and extra features kept (nothing removed). EN+BN unchanged
except the brand-note string, updated in both languages.

## Deviations found and fixed
- Theme: deep-navy dark + blue-grey light + cobalt/teal gradients
  everywhere -> Signal neutral white / black-grey, solid Signal
  blue #2C6BED own bubbles/buttons/badges, no gradients anywhere.
  Green now only presence dot + call-accept.
- Chat list: tinted cards/shortcut boxes -> full-bleed 72px rows,
  52px avatars, 16px name / 14px preview, blue pill unread badge
  (was teal circle), inset hairline after avatar, plain toolbar
  compose icon, 40px borderless grey search pill, flat LAN/shortcut
  rows, folder chips quiet (selected blue only).
- Conversation: grey-circle header icons -> plain Signal toolbar
  icons (back, 40px avatar, 16px name, 13px grey subtitle, phone,
  video, vertical overflow), 56px header; bubbles 16px text,
  borderless grey incoming, solid blue own, 78% max width; date
  pill medium weight; seen label grey (was teal); per-message
  overflow quiet text, no grey circle.
- Composer: Signal row — plain +, borderless grey pill field
  (16px), plain emoji, blue mic/send circle in both states
  (was grey mic / gradient send), 150ms background animation.
  Deepened in composer-signal-fidelity.md: multiline growing
  pill, emoji/camera inside the pill, whitespace-only keeps
  mic, + rotates to x, "Aether message" hint.
- Ticks: read/viewed no longer bright teal — Signal white checks;
  Seen time carries the read state.
- Call: accept green / end red / active white-on-dark controls,
  neutral scrim/on-dark text, speaking tile white border,
  e2e line neutral (was teal).
- Settings/contacts/groups: 20px semibold app-bar titles (was
  24px bold), segmented controls grey track + raised selected
  (was blue fill), brand swatches blue+grey (teal removed),
  section headers 12px semibold grey, text fields grey rounded
  borderless, grouped cards raised fill, primary buttons Signal
  blue. Verified pill blue-soft (was teal).
- Bottom nav: surface + top hairline, 64px, grey active pill,
  blue unread badge (was teal), neutral active label.
- Stories ring: solid blue unseen / grey seen (was gradient).
- Typing bubble dots grey; typing text Signal blue.

## 2026-12-27 — Signal-Android 8.40.2 source sync (step 1)

Source of truth: Signal-Android clone `signal-android/` at v8.40.2
(commit c05596c). Files read: `core/ui/.../values/core_colors.xml`,
`material3_colors_light.xml`, `material3_colors_dark.xml`,
`app/.../values/light_colors.xml`, `values-night/dark_colors.xml`,
`layout/conversation_list_item_view.xml`,
`conversationlist/ConversationListItem.java` and
`conversation/colors/ChatColorsPalette.kt`.

Theme (`theme.slint`):
- Surfaces/ink now use Signal's Material 3 palette instead of pure
  white/neutral grey: window/surface `#FBFCFF` light / `#1B1C1F` dark;
  raised `#F1F3F8` / `#23242A`; btn `#E9E9E9` / `#3B3B3B`; border
  `#808389` / `#5C5E65`; hairline `#D4D4D4` / `#3B3B3B`; text
  `#1B1B1D` / `#E2E1E5`; text2 and muted `#545863` / `#BEBFC5`.
- Own bubble is Signal's default chat colour (ULTRAMARINE `#315FF4`,
  was `#2C6BED`); incoming bubble is colourSurfaceVariant `#E7EBF3` /
  `#303133`.
- Accent text/focus/selection use colourPrimary (`#2C58C3` /
  `#B6C5FA`) and primaryContainer (`#D2DFFB` / dark `#333A4D`, one
  step below M3 `#464B5C` so the teal dot keeps 3.0 contrast); danger
  is colourError `#BA1B1B` / `#FFB4A9`. Button fill stays core
  ultramarine `#2C6BED` in both modes (Signal dark `#6191F3` fails
  white 4.5:1).

Chat list rows (Signal `conversation_list_item_view.xml` +
`ConversationListItem.java`):
- Row 84dp min height (was 72), 48dp avatar (was 52; shared-element
  flight updated to 48px, row offset 18px), 16dp gutter, 20dp gap to
  text, hairline starts at the text column (84px).
- Name BodyLarge 16sp normal weight; summary BodyMedium 14sp, up to
  2 lines with elide, secondary ink, never bold. Unread state is the
  date (medium weight, primary ink, not blue) plus the count badge
  (min 18dp, 13sp medium, 6dp side padding). `col-text-strong` was
  removed because nothing reads it after this change.

Checks: `tools/check_contrast.py`, `tools/check_ui_wiring.py`,
`tools/check_touch_targets.py` pass; `app.slint` compiles with
slint-build 1.19.1 and SLINT_COMPILER_DENY_WARNINGS=1. Not checked:
rendered pixels on a device.

Next slices (not done yet): conversation bubbles/compose metrics
(bubble padding 12/7dp, edge margin 32dp), call screen, settings
rows, Signal icon drawables, bottom-nav behaviour.

## Remaining deviations (honest, not faked)
- Bottom-nav tabs are Chats/Contacts/Groups/Settings (app feature
  structure), not Signal's Chats/Calls/Stories.
- Icons are text/emoji glyphs, not Signal's outline icon set
  (no icon font/assets in tree; adding one is a separate slice).
- Aether extras stay visible where Signal has none: node-health
  pill, folder tabs, nearby-LAN strip, per-message overflow,
  capabilities note, form-heavy settings/contacts/groups pages.
- No swipe-to-reply/archive, long-press sheet, or shared-element
  animations in Slint layer; press/row animations are the existing
  background fades plus composer/call transitions.
- Compile/device proof owed by integrator CI + owner phone test;
  geometry tests expect blue unread badge, which this restores.
