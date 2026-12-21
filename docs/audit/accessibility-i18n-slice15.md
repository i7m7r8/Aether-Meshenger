# Accessibility / i18n / error / offline — slice 15/15 (2026-12-21)

Scope: `ui_error_app` (new), `talkback_bridge_app` live-region
contract (unchanged, reused), `session_blocker_app`,
`retry_chip_app`, `android::system_locale_seed`,
`ui/{app,components,strings,theme}.slint`, `lib.rs` small
hunks marked `// slice15`. No push/CI/browser in this slice.

## First-run seed (font scale + language)

- Android: language from `Locale.getDefault().getLanguage()`,
  font scale from `Configuration.fontScale`, read over JNI in
  `android::system_locale_seed`. Desktop/JNI failure returns
  `None` and defaults stand — never a guessed seed.
- `load_extra_settings`: a true first run (no stored settings)
  seeds via `ui_error_app::resolve_seed` (bn only when the
  system says bn; font scale snapped to the offered
  85/100/115/130/150/175/200 buckets). Markers
  `language_chosen` / `font_scale_chosen` stay false until the
  user taps in Settings, so the system is followed until then
  and the in-app override wins forever after. A legacy
  settings file without the markers is treated as an explicit
  choice for both — existing users are never re-seeded.
- Fixed: `default_language` is now documented as a fallback,
  not a hardcoded first-run language; the `strings.slint`
  header claim now describes the real seed + typed-error
  localisation instead of the old REPORT.md pointer.

## Typed errors

- `UiError`/`StatusCause` (`ui_error_app`): stable code,
  `retryable`, one `UiAction`, exhaustive EN/BN `message`
  arms — a new variant without both translations does not
  compile. Unknown legacy errors render honest generic +
  `(E_UNKNOWN)` + verbatim detail.
- Migrated: session blocker / retry chip (blocker explains
  delegate to UiError arms; `NO_ATTEMPT_YET` typed), main
  per-page error lines (`show_error` classifies once at the
  boundary; recognised causes render typed, unrecognised keep
  legacy localised text + code), call-media-down site uses
  `show_typed_error` directly.
- Not yet migrated: the remaining `localise_ui_text_bn`
  string-match table still serves unmigrated status surfaces.
  Extraction plan: per surface, move its keys into the
  `StringKey` table, render typed, delete its match arms in
  the same change.

## Connectivity banner + queued surface

- Three distinct states — device offline (■), DHT
  unreachable (▲), peer offline (○) — derived from Android
  network facts (code 4 = known offline; unknown never claims
  offline), DHT readiness (starting ≠ unreachable, DHT-off by
  choice ≠ failure), and something actually waiting on a
  peer known offline. Anti-flap: 3 s dwell both ways
  (`ConnectivityDebouncer`), observed every 2 s by a UI timer
  plus on node-pill refresh. TalkBack: polite live region on
  the banner text; the bridge announces only on debounced
  change, so handovers do not chatter.
- Global queued surface under the node pill distinguishes
  local queue vs DHT mailbox deposit vs peer-relay pending
  (`QueueCounts`, one outbox load via
  `dht_mailbox_app::published_ids`); hidden at zero. Group
  rows are mailbox-or-local, never claimed as relay.

## Touch targets

- Floor 48px (`TOUCH_TARGET_MIN_PX`, `IconButton` component).
  Fixed this slice: sidebar profile avatar (36 visual / 48
  hit), header search + overflow (44 → 48), My QR (36 disc /
  48 hit), NodePill (36 visual / 48 hit), empty-state primary
  actions (48). 360px layout preserved: the title flexes
  (`min-width: 0`), no row grows wider than the sidebar.
- Documented exemptions (expanding steals neighbour taps or
  the element is not interactive): filter/folder chips and
  segmented tabs in horizontal scrollers, emoji/story grid
  cells, reaction chips / verified badge / seen ticks
  (non-interactive), full-width rows already ≥48 tall,
  switch visuals whose TouchArea already expands to 48.
- Remaining below floor, not silently claimed: conversation
  header icon buttons (44), attach-tray and story-viewer
  buttons, segmented controls without expanded hit areas.
  Next slice: expand TouchAreas beyond visuals there.

## Colour-only redundancy

- Presence: filled disc online vs hollow ring offline +
  `● Online` / `○ Offline` in avatar labels.
- DHT pill: ● ready / ▲ searching / ■ off glyph + label text.
- Ticks: distinct icon shapes (clock/single/double/eye/
  alert) + word label for TalkBack (`tick_label` contract).
- Banner/queue: shape glyph + words, never colour alone.

## Empty / loading states

Chats (existing, + loading now a polite live region),
contacts (+ My QR primary action), groups (+ New group),
calls (+ Start a call when truly empty, not when filtered),
stories (new empty block + Add story), search (existing
clear-search action). `EmptySurface` table is the EN/BN
contract; contacts/groups/calls load synchronously from the
store so no fake loading state is shown for them.

## i18n structure

- Key → locale table (`StringKey`/`localized`) for the 12
  keys this slice touches, mirrored in `strings.slint`;
  parity test asserts identical EN/BN text both sides.
  Baseline rows added; queue-stage keys justified as
  Rust-rendered in `tools/string-unused-justified.txt`.
- Plural helper owns EN singular rule + BN টি classifier +
  digit policy. Single number/date formatter policy:
  user-facing counts, durations, clock, dates use Bengali
  digits in BN (retry chip + blocker ages migrated);
  machine codes, ids, versions, percent settings stay Latin
  in both languages for screenshot/support parity.
- RTL decision: EN and BN are both LTR; no RTL mirroring is
  shipped or claimed. An RTL locale requires layout
  mirroring (row direction, bubble tails, swipe gestures,
  icon flipping) before any string table is added — adding
  translations alone would be a fake RTL claim.

## Captions gap (honest)

No speech-to-text exists in the app: voice/video notes and
calls have no captions. Voice chapters are pause markers,
explicitly not a transcript. The gap is stated in Settings
Help (`S.captions-unavailable`, EN/BN). Nothing fabricates
caption text; closing this needs an on-device ASR model
decision (size, licence, BN accuracy), not a UI toggle.

## Limits / device proof owed

- TalkBack announcement of the banner, 200% BN at 360px with
  banner + queue surface visible, first-run seed on a bn-BD
  device with large system font, and legacy-settings
  non-reseed all need a device run; host tests cover the
  pure logic only.
- Peer-offline banner requires known presence; with presence
  unknown it stays silent rather than guessing.

## R4 review fixes (2026-12-21)

- Seed every load: while a marker is present-but-false,
  `load_extra_settings` re-resolves from the current system
  Locale/fontScale on every load (persisting a changed seed);
  legacy absent markers are decided independently per marker
  (`seed_decision`): absent = legacy choice kept, present-false
  = follow system, present-true = in-app choice kept.
- Dead helpers: `format_clock_hm` wired into `format_time`
  (HH:MM, BN digits), `format_date_ymd` into backup
  verified/preview lines, BN month+digits in date separators,
  `presence_shape` prefix on real presence labels. Removed
  Rust duplicates with no surface: `dht_pill_shape`,
  `tick_label` (NodePill/SeenTicks in components.slint are
  the surfaces), `EmptySurface` (strings.slint + app.slint
  empty blocks are the contract, guarded by
  `empty_surfaces_wired_in_slint`).
- Banner/queue are global: rendered above the main row on
  every page except the immersive call screen, not
  chats-sidebar only. DHT readiness reads typed
  `AppState::dht_typed` (`DhtStatus::Ready`/`NotStarted`),
  never status-text substrings.
- String baseline: `opt-in-relay` wired in Slint (slice13),
  `route-wired`/`route-bluetooth` wired via AudioRouteItem
  kind+device-name rendering from `S.route-*` (slice12
  labels coordinated; earpiece/speaker remain Rust `tr`),
  baseline rows added for both route keys.
- Touch floor enforced: slice13 device/quality/profile rows
  and slice12 audio-route rows raised 40/44 -> 48px;
  `touch_target_floor_enforced_on_real_rows` parses the real
  Slint geometries through `touch_target_ok`. Documented
  exemptions unchanged (emoji grid cells, segmented tabs
  with expanded 48px TouchAreas, non-interactive badges).

## Completion round (2026-12-21): overlap exclusivity

Falsification found the 48px floor was nominal, not exclusive:
14 sibling pairs where centred expansion stole a wrong-target
strip from the neighbour (later sibling wins). All fixed in
layout, visuals unchanged where they were discs/icons:

- Header (search/audio/video/more + back/avatar): 48px cells,
  spacing 0, avatar 40px visual in a 48px cell. Title flexes.
- Folder reorder ‹/› and folder/search/mute/remind/emoji-tab
  chip rows: cells and Flickable viewports raised to 48px
  (a sub-48 viewport clipped expanded hits to its height).
- Selection bar copy/forward/delete: 48px cells, spacing 0.
- Bubble ⋯: 32→40px cell (4px expansion < 6px spacing, no
  bubble steal); selection checkbox 44→48px.
- Poll options 44→48px, close-poll 36→48px; poll panel
  create/cancel 44→48px.
- Add-people rows: 44→48px pitch (content-height follows).
- Moderation: controls moved to their own row of 48px cells
  under the slider row (4×48 beside the slider cannot fit
  360px); tile pitch 96px moderator / 48px otherwise. Pin
  state is now ring + Pin/Unpin label, not colour alone.
- Export toggles 44→48px (no strip stolen from ActionRows).
- Story swatches: two rows of four 48px cells, 37px discs
  (8×48 cannot fit 360px); selected = 3px ring + checked.
- Composer pill: emoji/camera/mic are 48px absolute cells
  partitioning the pill; field inset follows (48/96px).
- Chips: `min-width: 48px` so the layout cell is at least the
  hit area; expansion is zero, neighbours cannot be stolen.
- External-handoff sheet content is scrollable, so the
  BottomSheet height cap can never clip its buttons; every
  BottomSheet caller now contains a Flickable (guarded).

Guards: `tools/check_touch_targets.py` proves exclusivity for
measurable pairs (layout siblings, for-loop repeats, absolute
cells, Flickable clip, BottomSheet scroll, brace/paren/bracket
balance) and counts text-sized pairs it cannot measure (5
content-sized containers) instead of claiming them.
`tools/test_check_touch_targets.py` 12/12 with mutants
(shrunk header/moderation/composer/add-people/swatch cells,
Flickable clip, missing Flickable, unbalanced braces, comment
masking). Contrast guard hardened: anchored exactly-one
property declarations, per-element selection pairing with
checked tokens, white-on per mode, dark teal actually checked,
duplicate-token and balance tooling errors; mutants 20/20.
Rust audit: brace balance asserted in the parser, swatch
48-or-absent and chip min-width cell proofs, layout pins.

Still owed (device): 360px header title elision with 48px
cells, moderation row at 360px, swatch rows, TalkBack banner,
200% BN. Emoji grid remains the documented 41×48px exclusive
exemption (no expansion, cells partition).

## Guard wiring + falsification round (2026-12-21)

- Wiring: `check_touch_targets.py` is check 11 of
  `tools/check-feature-guard.sh` (contrast pattern, fail
  closed without python3; ~2s, per-push in the CI
  feature-guard job). No manifest/baseline row: the manifest
  scopes `crates/*/src/*.rs`, `ui/*.slint`, android java —
  tools scripts are outside it, and the app.slint edits below
  are same-line, so no floor moves. The mutant suite
  re-parses app.slint per mutant (16/16, ~13s here) and stays
  manual/nightly, not per-push.
- The 5 unmeasured pairs were not chips (the guard's old
  output text said so wrongly; fixed): safety banner vs
  chat-more menu, media-viewer header vs stage, story-viewer
  header vs stage, whiteboard header vs canvas, canvas vs
  tool row. The banner was a real steal (text-height cell,
  expansion past the 6px spacing); the stages/canvas are
  vertical-stretch containers whose expansion only exists
  under 48px tall. All four pinned `min-height: 48px`
  (slice15) — unmeasured 5 → 0, exact in the mutant suite.
- BottomSheet: the old guard proof was vacuous for the emoji
  sheet — its only Flickable is the fixed 48px category-tab
  strip; the content scrolls in the vertical-stretch
  ListView. Guard now requires a vertical-stretch
  Flickable/ListView descendant; all 7 callers pass (6 via
  Flickable, emoji via ListView). Fixed footers outside the
  scroll region (journey/translate/route) can still crowd a
  short landscape sheet — device check owed, not claimed.
- Conditional cells (`? 48px : 30px`, security line) are now
  measured at the smaller branch. The security line's 30px
  branch expands 9px into 6px spacing + hairline/dead space
  and later siblings win any strip, so no wrong-target tap;
  raising it to a permanent 48px row is a visual decision,
  not taken here.
- Header at 360px: padding 16 + six 48px cells = 304, title
  column gets 56px (~7 chars at 16px) before elision.
  Elision is clean (`overflow: elide`, `min-width: 0`, full
  text in the a11y tree) and no button is clipped, but the
  name is mostly hidden. Any fix removes/moves a header
  action (search) or adds a second row — owner decision,
  not a silent feature removal.
- Moderation pitch verified exact: slider row 48 + moderator
  row 48 = content-height 96px moderator / 48px otherwise,
  same flag drives row and formula, 3–4 cells partition at
  spacing 0, name/badges elide. The pitch formula itself is
  pinned only by the Rust audit needle, not this guard.
- Composer absolute cells partition the pill (emoji 0–48,
  camera width−96…−48, mic width−48…width; field inset
  48/96px follows, 16px when sendable). EN/BN are LTR and no
  RTL mirroring is claimed (see RTL decision above); RTL
  text typed in the field cannot underlap the cells because
  the field width excludes them. At 360px the pill is ~290px
  and the empty field ~146px, so the BN hint may elide.
  Cross-anchor overlap under a ~144px pill is outside the
  guard's absolute-pair proof and outside supported widths.
- Emoji exemption stands: 41×48px at 360px
  (`(360−32)/8`), TouchArea fills the cell with no expansion,
  so cells partition and nothing is stolen; 48px width needs
  a ≥416px window or fewer columns (Rust `COLUMNS` + grid
  a11y contract), not a layout tweak. Counted exactly once
  in the Rust audit.

Counts this round: touch guard OK 0 unmeasured, mutant
16/16, contrast guard OK + mutants 20/20, guard-wiring
tests 21/21, ui-wiring OK (its 1 violation at round start,
`group-joined-count`, was fixed by a parallel slice
mid-round). Feature guard fails only on expected baseline
drift (3 unmanifested files, capability + string
baselines; prepush --check: manifest 31 actions,
capabilities 1, strings 127, 0 blocked); touch and contrast
lines OK.
EN/BN strings untouched. Slint compile still unproven
(no local Slint build in this slice; brace balance + parsers
only) — device/CI proof owed.
