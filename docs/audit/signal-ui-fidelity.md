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
