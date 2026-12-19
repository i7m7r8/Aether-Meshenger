# UI audit — Signal + Jami redesign (Aether pure-Rust)

Scope: `crates/yzchat-app/ui/app.slint` as assigned. Note: during this
audit the shared tree was renamed by parallel work to
`crates/aether-app/ui/app.slint` (4,186 → 4,187 lines, `yzchat`→`aether`
in the header, a `col-teal: #00D09C` token appeared). Line numbers below
are from the audited snapshot; they may drift ±few lines. Shared tree
was not edited. Deliverables in `patches/` (see §7).

## 1. Verdict

The current UI is a competent, feature-complete Signal clone in one
4,186-line file (1 component, 0 imports, 149 in-out properties, 96
callbacks, 263 hardcoded English text literals). It is **not** yet the
owner's Signal+Jami mix, and it would look "untouched" to him because:

1. **Brand pair absent.** Cobalt `#2C6BED` exists only as the default
   accent; teal `#00D09C` was absent at audit start (one token added
   mid-audit by parallel work, unused). Worse, identity is incoherent:
   Slint defaults light+cobalt (`app.slint:269`), but Rust/store
   override to **dark + relay-teal `#2DD4A7`** (`lib.rs:14100-14101`,
   `records.rs:404-424`, fallback `lib.rs:13313`). First launch ≠ the
   documented design.
2. **Zero Bengali.** 0 Bengali characters, no language property, no
   `@tr`/i18n anywhere. EN+BN is entirely missing.
3. **Seen state invisible.** Read and delivered render identically:
   both white `✓✓` (`app.slint:1729`). No seen-time.
4. **No presence.** No online/last-seen anywhere (`online`/`last-seen`
   absent from UI; `last_seen_millis` exists only as a zeroed field in
   Rust). Avatars are grey circles with an initial — no colour, no
   presence dot. This is the biggest "looks untouched" factor vs
   Signal/Jami.
5. **Node status buried.** DHT/mDNS status text lives only in
   Settings; the sidebar shows one free-text `status-text` line. No
   peer count, no LAN/DHT health pill — the Jami identity strip the
   header comment promises does not exist as a surface.
6. **Call screen is text buttons on black** (76px circles labelled
   "Accept"/"Decline", 2×2 text grid narrow). Functional, PiP swap and
   duration pill exist, but no iconography, no cobalt/teal, no
   encrypted/verified strip, incoming screen has no video preview.

What is already good and must be kept: responsive model (700px
breakpoint, bottom nav, 360px-safe, ≥44px targets, keyboard spacers,
visible text-field boxes), folder tabs, LAN rail in sidebar, profile
overlay, QR scan + My QR, safety-number flow, polls/reactions/edit/
delete/forward/pin surfaces, call PiP/duration/mute/speaker/share,
light+dark palette derivation from two properties, geometry tests.

## 2. Design system (patches/theme.slint)

- **Cobalt `#2C6BED`** = primary: own bubbles (subtle gradient
  `#3574F2→#2563D8`), send, active nav/tab, links, unread badge.
  White on cobalt = 4.6:1 (AA).
- **Teal `#00D09C`** = live: presence dot, verified badge, seen ticks
  (bright `#5FF0C8` on cobalt), node-healthy pill, accept/active call
  controls, typing dots. Never white text on teal (1.9:1) — use ink
  `#04241B` on teal fills; teal-deep `#008A68` for teal text on light.
- **Brand gradient** cobalt→teal (135°) for logo, FAB/compose, unlock
  mark, call avatar ring — the one instantly-visible redesign cue.
- **Light:** Signal white `#FFFFFF`, bg `#F7F9FC`, raised `#EDF2F9`,
  text `#0F1B2D`, hairline `#E7EDF6`.
- **Dark:** deep navy `#0B1220` / surface `#121C2E` / raised `#1A2740`
  (replaces neutral grey `#1B1C1E` — visibly new, ties to cobalt).
- Fix `col-amber: #2C6BED` (amber that is blue, `app.slint:292`) →
  real amber `#B54708`/`#FFB224`; warnings currently render as links.
- **Remove the 6-colour accent picker** (or keep as "bubble colour"
  only). A user-picked pink accent destroys the cobalt+teal identity
  the owner asked for. Migration: ignore stored `accent`, default
  theme stays user choice but **default to light** per Slint doc, or
  follow system — decide once, make Rust+store+Slint agree.
- Type scale 20/16/15/13/11, 4pt spacing, bubble radius 18 + 6 tail
  corner, cards 16, pills full. Avatar palette: 8 Signal hues,
  deterministic from peer-id hash (Rust passes index; Slint can't hash).

## 3. Layout — beautifully arranged

- **Wide (≥700px):** Jami three-zone: 72px icon rail (Chats/Contacts/
  Groups/Settings + own avatar bottom) · 340px chat list · conversation.
  Today: 272px sidebar with text links at the bottom + main area.
- **Narrow:** keep single-column + bottom nav, but nav gets cobalt pill
  indicator + teal unread badge (`NavItem`), and a teal-gradient
  compose FAB above the nav (Jami). Today: 3px top rule + text.
- **Chat list rows:** coloured avatar + presence dot, name 16/600,
  preview with typing state in teal italic ("typing…" beats last
  message), time cobalt when unread, teal unread pill, verified ✓
  after name, hairline inset to avatar edge. Saved Messages pinned
  with a bookmark glyph avatar.
- **Chat header:** avatar+presence, name, subtitle priority:
  typing (teal) > online/last-seen > verified · path. **Remove the
  safety number from the subtitle** (`app.slint:1235` crams verified +
  path + safety number into one elided 12px line — unreadable and
  shoulder-surfable); it belongs in the profile overlay only.
  Folder/Archive/disappearing "chat tools" row (`:1316`) moves into
  the ⋯ menu — it permanently eats 36px above every conversation.
- **Sidebar header:** gradient logo, "Aether", node pill (§6) under
  it, search pill, folder tabs. Drop the second endpoint-ID search
  field from the sidebar (move to Contacts) — two stacked search
  pills is the current clutter.

## 4. Message surfaces

- **Bubbles:** own = cobalt gradient, white text, tail corner;
  peer = raised surface; group consecutive messages (tight 2px gap,
  sender name + coloured initial only on first); date pill stays.
- **Seen:** `SeenTicks` (patch) — queued ◷, sent ✓, delivered ✓✓
  white-70, **read ✓✓ bright teal**; plus "Seen 14:32" caption under
  the last read own message. Needs new `MessageItem.seen-time: string`
  from Rust (read-receipt timestamp; empty = hide). Group: "Seen by
  3" when receipts exist — do not fake it before Rust supplies counts.
- **Typing:** animated 3-dot `TypingBubble` (patch, teal) at list
  bottom + header subtitle; today a static grey pill above the list
  (`:1343`). Rust already supplies `typing-text`; keep text for a11y.
- **Reactions:** chip overlapping bubble bottom corner
  (`ReactionChip`), tap opens picker; today plain inline text inside
  the bubble (`:1621`). Picker: floating pill, 44px targets (exists),
  add "+" for custom sets.
- **Edit/delete:** replace the 6-pill action row (`:1750`, no wrap —
  overflows 360px) with a bottom sheet of 52px `ActionRow`s:
  Reply / React / Edit (own) / Forward / Pin / Delete. Delete opens a
  confirm sheet: **Delete for me / Delete for everyone** / Cancel.
  Today one tap on Delete immediately fires delete-for-everyone
  (`lib.rs:10613`, own-only, no confirm, no for-me). Needs new
  callback `delete-message-for-me(string)`; edited marker stays,
  styled italic meta; deleted placeholder stays with 🚫-free wording
  from `S.deleted-msg`.
- **Composer:** pill field + attach + emoji + gradient send circle
  (mic when empty — exists); reply/edit banner with cobalt bar
  (exists, recolour); attach sheet as icon grid, not 8 text chips.

## 5. EN + BN (patches/strings.slint)

`S` global with `lang: "en"|"bn"`, ~70 core keys translated (nav,
presence, message actions, identity/QR, calls, appearance). Wiring:
add `language` to SettingsRecord (default: system locale, fallback
en), Settings → Appearance gets English / বাংলা segmented control
beside Light/Dark, Rust sets `S.lang` at startup + on change
(immediate persist, like theme). Replace all 263 literals with `S.*`
(mechanical; do page by page). **Rust-generated strings also need
localising** or BN mode leaks English: `status-text`, `typing-text`
("X is typing"), `dht-status`, `mdns-status`, `lan-status`, all
`*-error`, `busy-text`, call-state, date labels (Today/Yesterday),
`peer-search-status`, `location-status`. Pass a lang enum into those
formatters; numbers/times use BN digits optionally (keep Latin digits
in safety numbers — they are compared out-of-band).
Font: Android system font covers Bengali; desktop needs a bundled
Bengali font (e.g. Noto Sans Bengali) or BN renders as boxes — verify
on desktop build. BN labels run ~15% longer; nav/composer short forms
are already used in the patch; re-run 360px geometry tests in BN.

## 6. Identity / QR / node status

- **Node pill** (`NodePill`) in sidebar header + Settings top:
  teal "Node ready · 61 peers · LAN" / amber "Finding peers…" / grey
  "Offline — local only". Needs Rust properties `node-state`,
  `node-peer-count` (DHT routing-table size + LAN count) — today only
  free-text `dht-status`/`mdns-status` exist. Tap → Settings → Network.
  Never show counts Rust doesn't actually know.
- **Own profile / identity card:** gradient header, big avatar,
  display name, fingerprint + safety number in mono grouped blocks
  with copy buttons, My QR button, verified-self note. Today profile
  overlay is a plain card; Settings identity is two text lines.
- **My QR:** full-screen sheet, white quiet zone (keep), name +
  fingerprint under code, Share/Copy invite actions. Scan screen:
  viewfinder frame with cobalt corners + hint text.
- **Peer profile:** avatar+presence, verified badge (teal) or amber
  unverified banner, safety number grouped 5×5, path (Direct/LAN/DHT/
  Relay) as labelled rows, Chat/Call/Video action trio, Block/Delete
  in danger zone at bottom.

## 7. Call screen

- Deep-navy `call-bg #071021` (not pure black), peer avatar with
  cobalt→teal gradient ring + pulse while ringing, name 26/700,
  state + duration pill (exists), **"End-to-end encrypted · Verified"**
  strip under name (Jami trust cue; only claim verified when true).
- Controls: `CallButton` grid — mute / camera / share / speaker as
  64px glass circles with labels, active state teal; end call red
  pill below. Incoming: teal Accept / red Decline big circles with
  glyphs (📞/✕), local preview PiP if video.
- Video: remote full-bleed, local PiP rounded-16 with border, tap to
  swap (exists), name/duration scrim top, controls scrim bottom;
  screen-share badge when sharing (exists as text — make it a pill).
- Group calls: header currently admits "1:1 for now" in amber text in
  every group chat — move that honesty into the call sheet, not a
  permanent banner.

## 8. Patches delivered (`patches/`)

| File | What | Apply |
|---|---|---|
| `theme.slint` | Cobalt/teal tokens, light+dark navy, gradient, type/shape scale, avatar palette | copy to `crates/aether-app/ui/` |
| `strings.slint` | `S` global, EN+BN ~70 keys | copy beside it |
| `components.slint` | Avatar+presence, VerifiedBadge, NodePill, SeenTicks, TypingBubble, ReactionChip, ActionRow, CallButton, NavItem, SectionHeader | copy beside it |
| `app-wiring.patch` | Imports, palette → Theme tokens, `theme-dark`→`Theme.dark` mirror, SeenTicks swap, animated typing, accent list brand-first | `git apply` from repo root after copying the 3 modules |

The wiring patch is the minimal visible step (new dark navy, real
amber, teal seen ticks, animated typing). Full redesign then swaps
surfaces to the components page-by-page (§3–7); each swap is
independent and geometry-testable.

**Rust-side changes required (not in patches):** agree default
theme/accent (kill `#2DD4A7` fallback), `language` setting + `S.lang`,
localised Rust strings (§5), `MessageItem.seen-time`,
`delete-message-for-me` callback, `node-state`/`node-peer-count`,
avatar colour index + presence/last-seen per chat/contact (needs a
real presence source — DHT/LAN reachability; until then show dot only
for LAN-reachable peers, never fake "online").

**Verification:** the three modules were compile-checked in a scratch
crate against Slint 1.19.1 (`cargo check --offline`, exit 0, all
components instantiated at 360px; one `root.phase` qualification in
`TypingBubble` was made after that check). The wiring patch was
generated as a diff against the audited `app.slint` snapshot.
Not verified:
on-device rendering, Bengali font on desktop, 360px BN layout,
geometry tests after wiring. Run `tests/modern_ui_*` +
`call_screen_geometry` after applying; add BN + dark variants.
