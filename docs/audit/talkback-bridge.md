# TalkBack bridge — feasibility implementation (2026-12-19)

Solo push: none — integrator includes these files. Device proof
still owed (Gate 0 in `talkback-device-checklist.md` is the
acceptance test); nothing here claims TalkBack is operable on a
phone until that run is recorded.

## The gap

Slint 1.19.1's Android backend
(`i-slint-backend-android-activity`) contains no accessibility
code at all. The UI renders into one native surface; every
`accessible-*` property in `ui/*.slint` (208+ labelled controls,
EN+BN) is inert on Android, while desktop exposes the same tree
through AccessKit. TalkBack found one unlabelled surface.

## What was built

Three parts, no fake layer:

1. **Snapshot** — `crates/aether-app/src/talkback_bridge_app.rs`
   walks Slint's accessible tree through the public
   `ElementHandle` API of `i-slint-backend-testing` 1.19.1
   (pinned to the Slint version; only element traversal is used,
   never its testing backend). Each visible accessible element
   becomes a node: physical-pixel bounds clipped to the
   window, Android class name mapped from the Slint role
   (Button/Switch/CheckBox/EditText/SeekBar/… — this is what
   TalkBack speaks as the role), label, value,
   checked/selected/enabled, range info, supported actions,
   plus a parent link to its scroll/collection container
   node and declared collection-item position (hierarchy
   slice below).
   Decorative `accessible-role: none` elements never appear;
   same-label/same-rect duplicates collapse to one stop.
   Traversal needs Slint debug info in generated code, so
   `build.rs` enables it for Android targets (any profile) and
   host debug builds (the integration test), not desktop
   release.
2. **Java virtual hierarchy** —
   `crates/aether-app/android/java/org/aether/TalkBackBridgeView.java`:
   a transparent, touch-transparent overlay in the decor view
   (not clickable, `onTouchEvent` returns false, not alpha-0 —
   an invisible host's virtual tree is skipped) whose
   `AccessibilityNodeProvider` serves the snapshot as virtual
   views. Swipe order is snapshot order = Slint tree order.
   Virtual accessibility focus is tracked in Java and dropped
   when its node vanishes.
3. **Actions back** — TalkBack click, scroll forward/backward
   (slider increment/decrement), expand and set-text forward
   through a RegisterNatives JNI callback (same pattern as the
   push natives) into a bounded queue; a 300 ms timer on the
   Slint event-loop thread drains it and invokes the element's
   own `accessible-action-*` callback. Java never calls Slint
   directly. Stale node ids are dropped, never guessed.

Live regions: label changes announce (polite queues, assertive
interrupts); a newly appearing polite region only records its
baseline so opening a screen does not read every status line.
Password fields carry `accessible-id: "aether-password"` (14
inputs in `app.slint`); the bridge marks them password and
never puts their value in the snapshot — `ElementHandle`
exposes no input type, so the marker is the reliable signal.

Cost when TalkBack is off: the timer checks
`AccessibilityManager.isEnabled()` and does nothing else — no
tree walk, no snapshot. Turning TalkBack off clears the Java
tree. A periodic (~3 s) forced re-push plus install retry
covers the asynchronous Java view install dropping an early
push.

## Verification done here

- Java: `javac -Xlint:all -Werror` clean against android-36
  `android.jar` (2026-12-19 deprecation sweep: `addAction(int)`
  replaced by `AccessibilityAction` constants unconditionally;
  `obtain()` constructors on API 30+, `setChecked(int)` on
  API 36+, deprecated forms only inside narrowly-suppressed
  pre-API fallback helpers; class-level suppression removed).
  CI android-check now runs this javac step against the
  API 37.2 jar so a new deprecation fails the build.
- Rust unit tests in the module: role→class mapping, bounds
  clipping/offscreen drop, live-region announce rules, JSON
  wire format, action queue bounds/stale-id drop.
- Host integration test `tests/talkback_snapshot.rs`: real
  `AppWindow` headless, snapshot has >10 labelled bounded
  nodes, chats tab activatable, no password value, JSON parses.
- Integrated compile/CI + device TalkBack run: **owed**.
  In particular `i-slint-backend-testing` as a production
  dependency on the Android target is unproven until CI
  cross-compiles it, and the overlay's touch fall-through and
  explore-by-touch behaviour need a phone.

## Honest limits / next slices

- **Hierarchy + collection info** (hierarchy slice,
  2026-12-19): every scroll/collection container with
  visible children is a non-focusable, unlabelled parent
  node (`setFocusable(false)`, API 28+
  `setScreenReaderFocusable(false)`, no accessibility-focus
  action) and the nodes inside it are its children in the
  Java provider; containers nest under an enclosing
  container. A std-widgets `ListView` element (it declares
  `accessible-role: list`, vertical orientation) merges
  with its inner `Flickable` (same left/top, scrollbar
  inset right/bottom) into one collection container; a
  plain `Flickable` becomes a collection only when a child
  declares `accessible-item-index`, so a settings page is
  a scroll container, not a fake list. Java sets
  `CollectionInfo` (selection mode none, hierarchical when
  collections nest) and `CollectionItemInfo` (span 1,
  selected state) from the snapshot. Counts and positions
  come only from UI declarations, never from visible
  order: a virtualised list materialises only visible
  rows, so an undeclared count is -1 (unknown) and an
  undeclared position is absent, rather than announcing
  the first visible row as item 1. Chat rows and search
  results now declare `accessible-item-index`/`-count`
  against their full models; the message list deliberately
  does not (its model is a paged window, not the whole
  history, so a window index would lie). The emoji grid
  (grid slice, 2026-12-19) declares a flat index
  (`row * 8 + column`) and the true total cell count per
  cell, plus an `aether-grid:8` marker id carrying the
  column count — Slint's item index is one-dimensional, so
  the bridge folds flat index + columns into row/column
  `CollectionItemInfo` and row/column `CollectionInfo`
  (rows = total folded by columns, last row may be short;
  container class `android.widget.GridView`). Marked cells
  disagreeing on the column count leave both dimensions
  and positions unknown, never folded by a guessed width;
  an unknown/inconsistent total leaves rows -1 while the
  declared column count stands. Java needed no change (it
  already serves row/column counts and positions
  generically). The sticker/GIF pickers (grid slice,
  2026-12-19) use the same declaration: they were unbounded
  vertical row lists in the composer (many installed-pack
  stickers pushed the composer off screen, and with no
  scroll container the bridge could attach no collection
  info at all); now each is a bounded virtualised
  `ListView` grid — stickers 4 columns (`aether-grid:4`),
  GIFs 3 wider columns (`aether-grid:3`) — Rust chunks the
  flat items into rows (`asset_rows`) and publishes the
  true total beside them, exactly like the emoji sheet.
  The GIF cell's accessible label is now the visible label
  (`bounce`), not the file name (`bounce.gif`). The
  installed-pack list above the sticker grid (pack-list
  slice, 2026-12-19) was the remaining unbounded piece of
  the picker: one 40 px row per installed pack in the
  composer column, so many packs pushed the grid (and the
  composer) off screen, and its Uninstall buttons all
  announced the bare word "Uninstall". It is now a bounded
  virtualised `ListView` (three 48 px rows visible, then
  it scrolls inside the picker; no pack-count cap — the
  model still carries every installed pack). Each row's
  name/detail text declares `accessible-item-index` /
  `-count` against the full `sticker-packs` model, so
  TalkBack announces "item N of M" with the true N after
  scrolling, including the bundled pack's row (which has
  no Uninstall button to carry the declaration); each
  Uninstall button's label now names its pack
  ("Uninstall <pack name>", localised verb + pack name).
  Import/Uninstall touch targets grew (36→40 px and
  30→36 px tall). No Rust or Java change: the model and
  callbacks are unchanged, and the bridge already serves
  one-dimensional collection info generically. Honest
  limits: nesting is inferred from geometry + tree order
  (`ElementHandle` exposes no parent), so a sheet over a
  page nests under that page and swipe still walks the
  page before the sheet; no headings or landmarks yet
  (Slint landmark roles exist, UI does not declare them).
  Device proof owed: entering the chat list announces the
  list and "item N of M" with the true N after scrolling,
  search results likewise, container nodes are never swipe
  stops, folder/stories strips keep swipe order, settings
  page announces no list position; emoji sheet cells
  announce grid row/column (e.g. row 2, column 3 of 8) with
  the true row after scrolling, in composer and reaction
  mode, EN + BN; sticker cells announce row/column of 4
  and GIF cells of 3, a many-sticker pack scrolls inside
  the picker with the true row after scrolling, and the
  last short row keeps the column range honest; with many
  packs installed the pack list scrolls inside its bounded
  three-row window (grid and composer stay on screen),
  each pack row announces "item N of M" with the true N
  after scrolling (bundled pack included), Uninstall
  announces its pack's name, and two-finger scroll on a
  pack row scrolls the pack list, not the grid below.
- **Polling, not events**: 300 ms while an accessibility
  service is enabled. The Android backend has no repaint hook
  to subscribe to; bounds can lag one poll during scroll.
- **Scroll containers** (scroll slice, 2026-12-19):
  `Flickable` elements — including the one inside every
  std-widgets `ListView`/`ScrollView` — are detected by type
  name during the walk. Every node whose centre lies inside
  one is marked `scrollable` in the snapshot and offered
  scroll forward/backward actions (plus the API 29+
  directional spellings, axis inferred from the container's
  shape: wide-short strips scroll horizontally) routed to
  the innermost containing container in tree order, so a
  horizontal strip inside a vertical page and a sheet list
  over the page behind it scroll themselves, not the page.
  The actions live on the row (and on the container node)
  because TalkBack's two-finger scroll acts on the focused
  node. A scroll
  action dispatches a wheel event of 80% of the container's
  page size at its centre (`ElementHandle::scroll`); the
  `Flickable` clamps at its limits. Sliders/spinboxes keep
  increment/decrement as their scroll action and editable
  fields keep theirs for the cursor; neither also scrolls
  the page. Honest limits: `ElementHandle` exposes no
  content size or offset, so both directions are always
  offered and scrolling past an end is a no-op rather than
  the action disappearing; there is no scroll-to-position;
  a container with no labelled descendants visible offers
  no scroll stop. Device proof owed: two-finger scroll on chat
  list / message history / settings moves a page and focus
  survives, folder-tab and stories strips scroll
  horizontally, sheet lists scroll themselves, slider
  scroll still increments.
- **Text fields** (focus/cursor slice, 2026-12-19):
  double-tap and `ACTION_FOCUS` dispatch a real pointer
  press/release at the field centre, so Slint takes focus and
  raises the IME as a touch tap does, then the cursor is
  placed at the tracked selection (end of text on first
  focus). `ACTION_SET_SELECTION` and movement-granularity
  actions (character/word/line/paragraph/page, extend
  selection) drive Slint's
  `accessible-action-set-selection-offsets`, converting
  Android UTF-16 offsets to Slint UTF-8 byte offsets;
  character steps are UAX #29 graphemes
  (`unicode-segmentation` 1.14, already in the lockfile), so
  Bengali conjuncts and ZWJ emoji move as one. Java mirrors
  the move optimistically and sends
  `TYPE_VIEW_TEXT_SELECTION_CHANGED` so TalkBack speaks the
  moved-over text immediately; Rust is authoritative and the
  next snapshot confirms. Hint text
  (`accessible-placeholder-text`), input type and the
  focused/selection state are exposed on the node.
  `ElementHandle` has no cursor getter, so selection is
  bridge-tracked from applied actions; IME typing is followed
  when the cursor sat at the old end of text, other external
  edits clamp. A sighted tap elsewhere can leave the reported
  focused flag stale until the next bridge focus. Password
  fields: focus and set-text work, but value never enters
  the snapshot, so selection/granularity are not offered.
  No clear-focus action (Slint exposes no public clear-focus;
  not faked). The same slice fixed the Java action constants,
  which were sequential numbers instead of the Rust bit flags
  — scroll-backward/expand/set-text gating was wrong.
  Device proof owed: double-tap composer/search/unlock field
  raises keyboard with cursor at end, character/word
  granularity speaks Bengali + emoji correctly, extend
  selection, hint announcement, password field focus without
  echo.
- **Long-press custom actions** (long-press slice,
  2026-12-19): Slint has no accessible long-press or
  custom-action callback, so the two `GestureArea` surfaces
  whose 450 ms long-press opens a sheet — chat row and
  message bubble — mark themselves
  `accessible-id: "aether-long-press:<localised label>"`
  ("Chat options" / "চ্যাটের অপশন", "Message options" /
  "বার্তার অপশন", from the strings table; the label rides in
  the id because the bridge does not know the UI language)
  and wire `accessible-action-expand` to their
  `long-pressed` handler. The snapshot turns the marker into
  `ACTION_LONG_PRESS` + `longPressLabel`; Java sets
  `setLongClickable`, adds `ACTION_LONG_CLICK`
  (double-tap-and-hold) and a labelled custom
  `AccessibilityAction` for TalkBack's local context menu,
  and both spellings dispatch to the same Rust action, which
  invokes the element's expand callback — the exact handler
  a touch long-press fires, haptic included. The expand bit
  is suppressed on marked nodes so the menu shows no
  duplicate unlabelled "Expand", and Rust refuses the action
  on any node the snapshot did not mark. In message
  multi-select mode the bubble marker is withdrawn (long-press
  toggles there; the shield's default action is the toggle,
  so a "Message options" entry would lie). Swipe-only
  gestures (chat archive, message reply) get no custom
  action: both also live in the sheet the long-press opens.
  Device proof owed: chat row local context menu shows
  "Chat options" (EN+BN) and opens the sheet
  (archive/mute/folder reachable), double-tap-and-hold on a
  chat row and on a message opens the same sheets, message
  menu entry absent in select mode.
- **Focus survival**: virtual focus is by snapshot id; a
  reordered tree can move focus. Stable ids need an identity
  the accessible tree does not currently expose.
- Upstream check still applies: if a Slint newer than 1.19.1
  ships Android accessibility, prefer it and delete this
  bridge (latest-everything rule).

## Files for the integrator

- `crates/aether-app/src/talkback_bridge_app.rs` (new)
- `crates/aether-app/android/java/org/aether/TalkBackBridgeView.java` (new)
- `crates/aether-app/tests/talkback_snapshot.rs` (new)
- `crates/aether-app/src/lib.rs` (module + `install` in `run_app`)
- `crates/aether-app/Cargo.toml` (`i-slint-backend-testing`
  production dependency; `Cargo.lock` edge refresh needed)
- `crates/aether-app/build.rs` (debug info Android/host-debug)
- `crates/aether-app/ui/app.slint` (14 password markers)
- this doc; `talkback-device-checklist.md` Gate 0 updated
