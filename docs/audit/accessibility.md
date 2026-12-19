# Accessibility audit — Signal UI (2026-12-19)

Scope: `crates/aether-app/ui/{app,components,icons,strings,theme}.slint`.
Method: WCAG 2.x contrast computation on every theme pair, static
touch-target scan (199 `TouchArea`s in app.slint), screen-reader
semantics scan. No device/TalkBack run — that proof is still owed.

## Headline finding (fixed)

Zero `accessible-*` properties existed anywhere. Every hand-rolled
Rectangle+TouchArea control was invisible or unlabelled to a screen
reader; only bare `Text`/`TextInput` got automatic roles.

Now labelled (role + EN/BN label + `accessible-action-default`
where tappable):

- Shared components: Avatar (image, presence in label),
  VerifiedBadge, NodePill (button), SeenTicks (status text:
  queued/sent/delivered/seen/viewed/played/failed), TypingBubble
  (polite live region), ReactionChip, ActionRow, CallButton,
  VolumeSlider (slider role, % value, increment/decrement),
  NavItem (tab, selected, unread count in label), BottomSheet
  scrim + grab handle (close button).
- `Icon` is `accessible-role: none` (decorative; parents label).
- All 11 settings switches: `switch` role, label from the row's
  own string, `accessible-checked`, default action = same toggle.
- Folder chips: `tab` role + selected state.
- Conversation header: back / audio call / video call / more
  (expanded state), with enabled state on call buttons.
- New strings (EN+BN): `a11y-sent`, `a11y-unread`, `a11y-avatar`;
  everything else reuses existing localised strings.

## Contrast (WCAG AA: 4.5 normal text, 3.0 large/non-text)

Passing already: body text 17.2/18.8, text2 6.5/10.0, white on
cobalt 4.74, danger 4.83/8.28, amber notes 5.20/7.69, call label
17.1.

Failed → fixed:

| Pair | Was | Now |
|---|---|---|
| cobalt text on dark cobalt-soft (VerifiedBadge) | 2.60 | 6.13 (`Theme.cobalt-text` #93B8F7 dark / #1D4FB8 light, 7.34 on white) |
| muted on raised, light | 4.04 | 4.68 (muted #757575→#6B6B6B; 5.33 on white) |
| muted on raised, dark | 4.05 | 5.21 (muted #8A8A8A→#9E9E9E; 7.84 on black) |
| failed tick on cobalt bubble | 2.08 (#FF8A80) | 3.36 (#FFD54F, non-text; status also in Seen label) |

Known, accepted (non-text / large-bold, ≥3.0): white icon on
danger-bg 3.91, white on accept-green 3.19, avatar initials
3.08–4.76 (large bold; identity also in text beside it),
cobalt icon on black 4.43. Presence dot is colour-only but the
same state is in the header subtitle text and avatar label.

## Touch targets (Android guidance 48dp)

Good: chat rows 72, ActionRow 52, NavItem 60, call circles
52–64, header buttons 48 tall, settings rows 56.

Fixed: NodePill 28→36, folder chips 32→40, VolumeSlider
28→48, switch TouchArea expanded to 48 tall (visual 52×32
unchanged).

Remaining below 48 (documented, not silently claimed):
many 44px buttons (iOS minimum; height often 44–48, width 40–44
in the conversation header — widening breaks the 360px Signal
header), 36–40px segmented controls and attach-tray buttons,
32px story/emoji cells, 28px story-viewer buttons. Next slice:
expand TouchAreas beyond visuals where neighbours allow,
starting with segmented controls and attach tray.

## Still owed

- TalkBack/VoiceOver device pass (labels above are static-only
  verified until then; Slint Android accessibility bridge is
  the platform risk).
- ~~Remaining ~150 unlabelled TouchAreas~~ DONE 2026-12-19:
  all 208 TouchAreas in app.slint now carry role + EN/BN label
  + accessible-action-default (190 added this slice, 18 were
  already labelled via parent/components; seek bars are
  sliders with increment/decrement, member rows checkboxes
  with checked state, segmented controls tabs). Chat-row and
  message GestureAreas labelled too (name+unread+preview /
  message text + options; default action = tap / long-press).
- ~~Dynamic type / font scaling~~ DONE 2026-12-19 (in-app),
  extended same day to large type: Settings -> Appearance
  font size 85/100/115/130/150/175/200% (two chip rows,
  percent labels, EN+BN accessible names), persisted in
  ExtraSettings (stored value re-snapped on restore, so a
  corrupt percent cannot restore a wild scale).
  `Theme.font-scale` multiplies every font-size;
  `Theme.layout-scale` (= max(1, font-scale)) grows
  text-bearing fixed rows/bars (chat/search/contact rows,
  settings rows, segmented tracks, touch token) so 2.0x
  labels are not clipped by 1.0x geometry. Icons/avatars
  deliberately do not grow. Still not following the
  Android system font scale (Slint exposes no such value);
  the in-app control is the honest substitute. Device
  proof owed: 200% BN at 360px — settings chips, chat
  rows, composer, sheets scroll without clipped text.
- ~~Reduced motion~~ DONE 2026-12-19 (in-app): Settings ->
  Appearance toggle, persisted; `Theme.motion*` tokens zero
  every animate duration, typing dots still, bottom-sheet
  close instant. Platform animator-duration scale is not
  read (no Slint API); in-app toggle is the substitute.

## Follow-up slice (2026-12-19, Signal gap re-audit)

The tree had grown to 348 TouchAreas since the first pass;
re-scan found four gap classes, all fixed in app.slint /
strings.slint:

- **Text fields**: 29 of 48 `TextInput`s had no
  `accessible-label` (placeholder was a sibling `Text`, never
  associated). All 48 now labelled EN+BN, reusing the visible
  placeholder/section string; 4 new strings where none existed
  (`a11y-rename-contact`, `a11y-max-video-quality`,
  `a11y-profile-start`, `a11y-profile-end`). Poll options are
  numbered (`Option 1`…), as Signal announces them.
- **Tab selected state**: 25 of 35 `tab`-role controls
  (calls row, call filter, channel visibility/join/comments,
  theme, language, video quality, app-lock timeout, presence /
  username / story privacy, gallery tabs) announced no
  selected state. All now carry `accessible-item-selected`
  bound to the same condition that paints the highlight.
- **Live regions**: only the typing bubble was a live region;
  every status/error line (32: unlock/chats/contacts/groups/
  call/settings/story/media errors, DHT/mDNS/push/relay/
  profile/backup statuses, QR scan, canvas) was silent to a
  screen reader. Now `accessible-role: text` +
  `accessible-live-region: polite`. `lan-status` deliberately
  excluded — persistent diagnostics would chatter.
- **Disabled state**: 14 TouchAreas with `enabled:` had no
  `accessible-enabled` mirror (message media/voice/poll
  actions in selection mode, QR scan while scanning); the
  chat security line announced as a button even in group
  chats where it is not tappable. All mirrored now.
- **Identical labels**: story background swatches and
  whiteboard colour/width chips all announced the same label;
  now numbered, and story swatches carry `accessible-checked`.
- **Touch targets**: segmented tabs (theme/language/font-size
  40px visual in a 52px track; app-lock timeout, presence /
  username / story privacy 40px) now have 48–52px hit areas
  expanded beyond the visual, switch-style. Folder chips
  (40px, horizontal Flickable) and attach-tray/emoji cells
  remain below 48 — expanding those steals neighbour taps.

Verification: static re-scan — 0 unlabelled TextInputs,
0 tabs without selected state, brace/paren balance 0, all
new S keys present EN+BN. Integrated compile/CI + TalkBack
device pass still owed (see Still owed above).

## TalkBack slice (2026-12-19)

- **Gate 0 finding:** vendored Slint 1.19.1 Android backend
  (`i-slint-backend-android-activity`) contains no accessibility
  code — no AccessibilityNodeInfo/virtual hierarchy — so every
  `accessible-*` label above is currently inert on Android
  (desktop AccessKit path unaffected). Full analysis, bridge
  options and the owner-run acceptance checklist:
  `talkback-device-checklist.md`. Honest claim until a bridge
  lands: labels complete in tree, Android TalkBack not yet
  operable.
- Images: 21 `Image` elements got an explicit decision — QR
  codes (4) image + purpose label, call/viewer video+photo
  labelled, decorative duplicates (message photo, video-note,
  sticker/GIF thumbs, gallery tile, QR scan preview)
  `accessible-role: none`, trail map/profile role explicit.
- Download/video-note progress bars: `progress-indicator` +
  label + % value, deliberately no live region.
- Incoming-call state, SOS banner, equivocation warning:
  assertive live regions.
- 7 new EN/BN `a11y-*` strings. Verification: static only
  (brace balance 0, all S keys present EN+BN, role/liveness
  names checked against vendored Slint 1.19.1 enum source);
  integrated compile/CI + TalkBack device pass still owed.

## TalkBack bridge slice (2026-12-19, later)

- Own bridge implemented (checklist option 2): accessible-tree
  snapshot via `ElementHandle`, Java virtual hierarchy
  (`TalkBackBridgeView`), JNI action queue drained on the Slint
  thread, live-region announcements, password values never
  snapshotted. Design, verification and limits:
  `talkback-bridge.md`. Device TalkBack run still owed; the
  honest claim is now "bridge implemented, operability
  unproven", not "labels inert".

## Contrast slice (2026-12-19, all-surfaces re-audit)

The first pass checked pairs on white/black only. Recomputing
every text token on every surface it is painted on
(window/surface/raised/btn/cobalt-soft/teal-soft/amber-bg,
light+dark) found real AA failures, all fixed at token level:

| Pair | Was | Now |
|---|---|---|
| accent/success text (`col-accent-text`, `col-success` = plain cobalt) on raised/btn, light | 4.16 / 3.91 | 6.44 / 6.05 (`Theme.cobalt-text`) |
| same, dark (surface/raised/btn) | 3.64 / 2.95 / 2.40 | 8.56 / 6.94 / 5.65 |
| danger text on raised/btn, light | 4.24 / 3.98 | 5.03 / 4.73 (#C81E1E) |
| danger text on btn, dark | 4.48 | 4.98 (#FF8A80) |
| white on danger-bg (buttons, SOS banner) | 3.91 | 5.74 (#C81E1E) |
| amber text on btn, light | 4.48 | 5.19 (#A63F06) |
| muted on btn, light / dark | 4.40 / 4.25 | 4.74 / 4.78 (#666666 / #A8A8A8) |
| avatar initials + story text, 4 of 8 palette entries | 3.08–4.31 | 4.74–5.23 (darkened, hue kept) |
| white on accept-green / end-red call circles | 3.19 / 3.91 | 5.45 / 5.74 (teal-deep / #C81E1E) |
| presence + node dots on cobalt-soft, light | 2.73 | 4.67 (teal-deep in light) |
| volume fill on its track (call screen) | 2.48 | 4.81 (#7AA7F0) |
| muted speaker icon on worst-case player bar | 2.38 | 4.50 (#BDBDBD) |
| whiteboard clear-confirm label | 4.23 | 5.74 |
| bottom-sheet grab handle (0.55 opacity) | 2.32 | 5.74 (full muted) |

Non-text boundaries: switch track+thumb (27 switches) gained a
`text2` border — off-state track was raised-on-white 1.14,
invisible in light mode; whiteboard colour chips unselected
border hairline (~1.2) → muted; reaction-chip border → muted;
quote/pin bars cobalt-on-raised dark 2.95 → cobalt-text.

Verified already-correct (no change): selection foreground
paired on all 55 inputs (next line, not same line), white
GIF/not-downloaded labels on 60% scrim over a white photo
5.74, player `#cccccc` on the 70% bar 5.26, folder badge
cobalt-on-white 4.74, failed tick 3.36, focus border
cobalt-on-surface 4.74/3.64.

Regression guard: `tools/check_contrast.py` (11/11 tests in
`tools/test_check_contrast.py`) parses theme.slint and asserts
all pairs above plus the accent-text/selection invariants;
wired as check 10 in `tools/check-feature-guard.sh`, so CI
fails before compile if a token regresses. Canvas stroke
colours remain user content (chip boundary now identifies
them); hairline/border dividers stay decorative — no
information is carried by them alone. Device proof owed:
light-mode switch off-state, avatar initials at 36px, SOS
banner, BN 360px.
