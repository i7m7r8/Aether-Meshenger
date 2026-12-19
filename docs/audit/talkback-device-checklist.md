# TalkBack device checklist — AetherMesh (2026-12-19)

Owner-run checklist for the two-phone test. Nothing here is
device-proven until a run is recorded in the table at the end.
Solo push: none — integrator includes this file.

## ⚠️ Gate 0 — read first: bridge implemented, device proof owed

Update 2026-12-19 (later slice): option 2 below now exists in
tree — `talkback_bridge_app.rs` snapshots Slint's accessible
tree through `ElementHandle`, `TalkBackBridgeView.java` serves
it as a virtual hierarchy, actions return through a JNI queue.
Full design + honest limits: `talkback-bridge.md`. Gate 0 is
now: install the build, enable TalkBack, and verify explore-
by-touch announces labelled controls and swipe walks them.
Until that run is recorded below, TalkBack operability is
**unproven**, and the analysis under this heading stands as
the record of why the bridge was needed.

Verified in the vendored Slint **1.19.1** sources
(`i-slint-backend-android-activity-1.19.1`): the Android backend
contains **no accessibility code at all** — no
`AccessibilityNodeInfo`, no virtual view hierarchy, no
`contentDescription` plumbing (the only "accessibility" hit in
the crate is a comment about animator duration). The
`accessible-*` properties in `ui/*.slint` compile into Slint's
internal accessible tree, which desktop backends expose via
AccessKit, but on Android nothing forwards that tree to
TalkBack.

Expected result today: TalkBack explore-by-touch finds one
unlabelled surface (or nothing), swipe navigation does not walk
the controls, and none of the EN/BN labels below are announced.
That is a **platform gap, not a labelling gap** — the labels are
already in the tree (see `accessibility.md`) and become live
the moment a bridge exists.

Remediation options, in order of preference:

1. **Upstream Slint Android accessibility** — check whether a
   Slint newer than 1.19.1 ships it before building our own
   (latest-everything rule; re-check at integration time).
2. **Own bridge in the Java glue**: an
   `AccessibilityDelegate` + virtual view hierarchy
   (`AccessibilityNodeProvider`) fed from Rust with each
   accessible node's bounds, role, label, state and actions,
   plus focus/scroll events back into Slint. This is a real
   subsystem (bounds invalidation on every repaint, virtual
   focus vs. touch focus, scroll actions for Flickable/ListView,
   text-field editing actions), not a label tweak.
3. **Interim, honestly labelled**: root-view
   `contentDescription`, notification actions (already
   MessagingStyle), haptics/earcons for call/SOS. This helps a
   TalkBack user *around* the app; it does **not** make the app
   itself operable and must never be claimed as TalkBack support.

Until 1 or 2 lands, run Gate 0 only, record the result, and do
not burn a full pass. The rest of this checklist is the
acceptance test for the bridge when it exists.

## Setup (record every run)

- Phone A / Phone B: model, Android version, TalkBack version,
  TTS engine + language (test **EN and BN** separately; BN needs
  a Bengali TTS voice installed or labels read as gibberish —
  that is a TTS gap, record it, don't score it against the app).
- Aether build: versionName/versionCode, commit SHA, APK SHA-256.
- Settings matrix per run: app language EN/BN × font size
  Default/Extra large (1.3) × theme light/dark. Full matrix on
  the release candidate; EN+Default+light for smoke runs.
- TalkBack: Settings → Accessibility → TalkBack on; "Speak
  passwords" off (default); explore-by-touch on. Know the
  gestures: swipe right/left = next/previous item, double-tap =
  activate, two-finger swipe = scroll, swipe down-then-right =
  local context menu (long-press actions live there: "Chat
  options" / "Message options", EN+BN), back gesture = leave
  screen/sheet.

## Global checks (every screen)

1. Explore-by-touch: every control announces **role + label**
   (button/switch/tab/slider/checkbox/image/text), never
   "unlabelled", never the raw icon name, never English in BN
   mode (proper nouns excepted).
2. Swipe order follows visual order; no item is reachable twice
   (decorative images/icons must be skipped — message photo,
   sticker/GIF thumbnails, gallery tiles, QR scan preview are
   `accessible-role: none` because a labelled button covers
   them), and no visible control is unreachable.
3. Double-tap activates **exactly once** (no double-send, no
   toggle flipping twice — this is the classic
   `accessible-action-default` + `clicked` double-fire risk;
   test send, switch toggle, reaction, accept-call).
4. Focus survives repaints: typing indicator, presence
   heartbeat, message arrival, DHT status updates must not
   yank TalkBack focus to the top or drop it to nothing.
5. Overlays (bottom sheets, menus, viewers, banners): focus
   moves into the overlay on open, cannot swipe to controls
   behind the scrim, scrim/grab-handle announces "Close" and
   closes, and focus returns to the invoking control on close.
6. Live regions: typing + status/error lines announce politely
   (no interruption, no repetition loop); incoming call, SOS
   banner and equivocation warning announce assertively.
   Progress bars (download, video-note) must **not** chatter —
   they are focusable values only.
7. Text fields: label announced on focus (not just placeholder
   text), entered text read back, cursor/selection actions work,
   incognito keyboard does not break TalkBack typing.
   Double-tap on composer/search/unlock field raises the
   keyboard with the cursor at the end of existing text;
   character granularity speaks Bengali conjuncts (ক্ষ) and
   ZWJ emoji as one character, word granularity lands on word
   ends, extend-selection grows the selection; password field
   focuses without echoing typed characters.
8. Scrolling: two-finger scroll and swipe-past-end both move
   chat list / message history / settings a page at a time;
   folder-tab and stories strips scroll horizontally; a sheet
   list scrolls itself, not the page behind it; a slider's
   scroll action still increments it; virtualised rows do
   not lose focus or announce stale (recycled) names.
   Hierarchy/collection: container nodes are never swipe
   stops; entering the chat list announces the list and each
   row's true "item N of M" (scroll first — N must not reset
   to the first visible row); search results likewise;
   message history and settings announce no invented list
   position (paged window / plain page). Emoji grid: cells
   announce row/column within the 8-column grid (scroll
   deep first — the row must be the true row, not the first
   visible one), last short row columns stay in range,
   composer and reaction mode, EN + BN.
9. Back gesture: closes sheet → leaves chat → leaves app, in
   that order, and TalkBack announces the new screen.
10. 360px + Extra-large font + BN: no clipped/unreachable
    control, labels wrap instead of truncating mid-word.

## Per-screen acceptance

### Unlock / app lock
- PIN pad digits announce; entered count announced without
  speaking the PIN; wrong PIN error is a live region; biometric
  prompt is reachable and its cancel returns focus to the pad.

### Chats list
- Node pill announces node state; folder chips are tabs with
  selected state + unread in label; story rings announce author
  + unseen state; chat row announces name, unread count,
  preview, time, muted/pinned/archived state; long-press menu
  (archive/mute/folder) reachable via the "Chat options"
  local-context-menu action and double-tap-and-hold;
  search field labelled, clear-search announced, results update
  without focus loss.

### Conversation
- Header: back, name + presence/security line, audio/video call
  (disabled state when not callable), more (expanded state).
- Messages in order; own-message ticks announce
  queued/sent/delivered/seen/viewed/played/failed as text, not
  colour; reactions announce emoji + count + who; reply quote,
  edited marker, disappearing countdown, view-once state read.
- Voice note: play/pause label flips, duration + chapters
  reachable; photo/video: "Open media" button, viewer announces
  Photo/Video, seek slider value % with increment/decrement,
  mute toggle state; poll options are checkboxes/radio with
  vote counts; download progress focusable %; file row name +
  size; location trail map announces the schematic-map note,
  geofence editor chips carry checked state.
- Selection mode: each message checkbox checked state, toolbar
  count + copy/forward/delete labels, delete-for-everyone
  confirm is a labelled two-step.
- Composer: attach, emoji, voice-record, send labels; typing
  indicator polite; scheduled-send and disappearing timers
  announce chosen value; sticker/GIF picker grids announce
  cell label plus grid row/column (stickers of 4, GIFs of 3;
  thumbnail decorative), and a pack with many stickers
  scrolls inside the bounded picker; the installed-pack
  list above the grid is bounded to three visible rows and
  scrolls inside the picker however many packs are
  installed, each pack row announces name + sticker count
  plus "item N of M" with the true position after
  scrolling (bundled pack included), Uninstall announces
  its pack's name, and two-finger scroll on a pack row
  scrolls the pack list rather than the sticker grid.

### Contacts / QR / invite
- Add-contact, search-by-ID field label; **shown QR codes**
  (invite, username, safety-verify) announce "QR code, for
  another phone to scan" and the text alternative beside them is
  reachable; QR **scan** preview is skipped, scan status is a
  live region, torch/close labelled; safety number read in
  groups, mismatch warning assertive.

### Groups / channels
- Member rows checkbox + checked; admin/owner state in label;
  channel visibility/join/comments segmented tabs selected
  state; invite roster and equivocation banner (assertive,
  copy/share/dismiss reachable).

### Calls
- Incoming: assertive announcement with caller name, Accept /
  Decline reachable by swipe in ≤3 stops, ringtone does not
  drown TTS. Active: mute/speaker/camera/screen-share toggles
  announce state (label flip or checked), end-call labelled,
  timer readable, remote/local video announced as image with
  peer name, group tiles announce name + speaking state (not
  colour ring only), volume sliders % + increment/decrement,
  call-waiting accept/decline, quality/readiness lines readable,
  missed-call notification actions work from the shade.

### Stories / gallery / viewer
- Composer background swatches numbered + checked; viewer
  prev/next labelled, author + time + caption read, reply field
  labelled; gallery tabs selected state, tiles announce label
  (thumbnail decorative), not-downloaded state in label.

### Settings
- Every switch: role switch + checked state + row label;
  segmented controls (theme/language/font size/privacy/
  app-lock timeout) tab + selected; sliders (volume) value %;
  status lines (DHT/mDNS/push/relay/backup/profile) polite live
  regions; passphrase fields labelled, strength/result announced
  without speaking the passphrase; equivocation proof paste +
  verify result (verified/unconfirmed/mismatch/invalid) read in
  the app language.

### SOS / whiteboard / constellation (known limits)
- SOS: kind chips checked state, send/cancel/ack labelled,
  banner assertive on the receiving phone.
- Whiteboard: canvas announces stroke/author count status;
  drawing itself is not TalkBack-operable — record as known
  limit, colour/width chips numbered + checked, undo/clear
  labelled.
- Constellation: peer stars announce name; summary text is the
  accessible equivalent — verify it is reachable.

### Notifications (outside the app)
- Message notification reads sender + text (or hidden-content
  form when privacy set), reply/mark-read actions operable;
  incoming-call notification answer/decline; SOS notification
  bypasses mute as designed.

## Remaining a11y gaps found this slice

Fixed in tree (compile/CI + device still owed):
- 21 `Image` elements had no explicit role/label decision:
  QR codes (4) now image + purpose label EN/BN; call remote/
  local/group-tile video, media/story viewer photo+video now
  labelled; decorative duplicates (message photo, video-note
  frame, sticker/GIF thumbnails, gallery tile, QR scan preview)
  now `accessible-role: none` so TalkBack does not stop on
  unlabelled images beside labelled buttons; trail map/profile
  role made explicit.
- Download + video-note progress bars were colour-only
  rectangles: now `progress-indicator` with label + % value
  (no live region — deliberate anti-chatter).
- Incoming-call state line, SOS banner, equivocation warning
  were silent text: now assertive live regions (Slint 1.19.1
  `AccessibleLiveness::Assertive` verified in vendored source).
- 7 new EN/BN strings (`a11y-qr-code`, `a11y-photo`,
  `a11y-video`, `a11y-remote-video`, `a11y-local-preview`,
  `a11y-download-progress`, `a11y-playback-progress`).

Still open (documented, not claimed):
- **Android TalkBack bridge implemented, unproven on device**
  (Gate 0 above, `talkback-bridge.md`) — container hierarchy
  + collection info, 300 ms polling; scroll-container
  actions and text-field focus/cursor and long-press custom
  actions implemented, all device-unproven.
- No heading/dialog/list-item roles used: Slint 1.19.1
  `AccessibleRole` has no heading/dialog variant (landmarks
  exist: banner/main/navigation/search/region — worth adding
  to chat list / conversation / settings once a bridge can
  consume them; adding now is unverifiable churn).
- Stateful call toggles convey state by label flip only
  (mute/unmute), not `accessible-checked`; decide with bridge
  behaviour in hand.
- Touch targets below 48dp remain where neighbours would steal
  taps (folder chips 40, attach tray, emoji cells, story-viewer
  28) — see `accessibility.md`; TalkBack focus rect vs. touch
  target to be measured on device.
- System font scale / animator-duration scale not read (no
  Slint API); in-app font size + reduced-motion are substitutes.
- Whiteboard drawing, QR scanning aim, constellation spatial
  layout have text equivalents only.

## Run record (fill per device run)

| Date | Build SHA | Phone/Android/TalkBack | Lang/font/theme | Gate 0 | Screens passed | Failures (severity) | Tester |
|---|---|---|---|---|---|---|---|
| | | | | | | | |

Failure report fields: screen, gesture, exact announcement
heard, expected announcement, EN/BN, screenshot or screen
recording, whether it also fails with TalkBack off (visual bug
vs. a11y bug), severity: blocker = cannot complete the task,
major = completable with workaround, minor = wrong/extra
announcement.

Exit criteria for "production-grade TalkBack": Gate 0 passes
(bridge present and announcing on a phone), every per-screen item passes in EN and BN at
Default and Extra-large font, no blocker/major open, and the
run is recorded above with build SHA. Until then the honest
claim is: **labels complete in tree, bridge implemented,
Android TalkBack operability not yet device-proven**.
