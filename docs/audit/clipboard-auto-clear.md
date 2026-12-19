# Sensitive-clipboard auto-clear timer

Closes the "Clipboard auto-clear absent" gap in
`external-handoffs.md` ("timed clear-if-unchanged for
secret copies owed").

## What was wrong

Every Aether copy — invite links, channel join links
(bearer secrets), username links, push endpoints, safety
numbers, key-rotation statements, message bodies,
multi-select copies, gloss copies, diagnostics reports —
went to the system clipboard and stayed there until the
user happened to copy something else. Android 13+
sensitive marking hid the preview, but the text itself
lingered indefinitely, readable by any focused app or
keyboard with clipboard access. Desktop had no marking
and no clear at all. The UI notes told the user to clear
the clipboard by hand.

## Fix

- `crates/aether-app/src/clipboard_app.rs` (new): each
  successful copy arms a timer. After 60 s the clipboard
  is cleared **only if it still holds exactly what Aether
  copied** (BLAKE3 hash comparison; only the hash is
  kept, never the text, and the read-back text is wiped
  after comparing). If the user copied something else in
  the meantime, that copy is never clobbered. A newer
  Aether copy supersedes the older timer and starts its
  own 60 s window.
- Wiring is in the single `copy_text_to_clipboard` funnel
  in `lib.rs`, so every existing and future copy site
  (message, multi-select, invite, channel join, username,
  push endpoint, safety number, proof bundle, gloss,
  gallery link, diagnostics) is covered with no per-site
  opt-in to forget. The timer arms only on copy success.
- Android (`android.rs`): new `clipboard_text()` /
  `clear_clipboard()` JNI. `clearPrimaryClip` on API 28+,
  empty plain-text clip on API 26–27. Since Android 10
  only the focused app may read the clipboard, a
  backgrounded check gets `None` and retries every 30 s
  for ~14 more minutes (clearing when the user next
  brings Aether forward) instead of clearing blind and
  risking the user's newer copy from another app.
- Desktop: `arboard` `get_text` compare + `clear`.
- UI: `clipboard-honesty-note` and `bearer-clipboard-note`
  (EN+BN) now say Aether clears the clipboard itself
  after 60 seconds unless the user copies something else
  first, instead of telling the user to clear it by hand.

## Tests

Unit tests in `clipboard_app.rs`: decision matrix
(unchanged → clear, changed/empty → keep, unreadable →
retry, superseded → exit), timer clears after an
unreadable first check, timer never clobbers a changed
clipboard, superseded timer exits without clearing,
unreadable clipboard gives up after bounded retries
(first check + N retries, thread never lives forever).

## Honest limits

- Clipboard history, keyboards, and the paste target may
  keep their own copies; clearing the primary clip does
  not reach those (stated in the UI notes).
- The timer is in-memory: if the process dies within the
  picked window, nothing clears.
- On Android, if Aether stays backgrounded for the whole
  ~15-minute retry window, the copy is not cleared (the
  read restriction makes clear-if-unchanged unverifiable,
  and blind clearing could destroy the user's newer
  copy). Returning to Aether inside the window clears it.
- ~~No settings toggle or duration picker yet~~
  Superseded: Settings -> Messages & privacy now offers
  15 s / 30 s / 1 min (default) / 2 min / 5 min / Never
  (`clipboard_clear_secs` in encrypted ExtraSettings,
  normalised to the offered set; stored garbage falls
  back to 60 s, never to "never"). The copy funnel reads
  a process-wide mirror applied at startup and on change.
  Changing the delay reschedules a still-pending copy
  from its original copy time (already past the new
  delay = clear now if unchanged); picking Never cancels
  the pending clear, and switching back later in the
  session can still clear that copy if unchanged. The
  honesty/bearer notes now name the picked-time setting
  instead of a fixed 60 s, and the picker note warns
  that Never leaves bearer links on the clipboard.
- Integrated compile/test not locally proven (parallel
  build-lock contention); integrator fmt/clippy
  `-D warnings`/workspace test + Android cross-check is
  the verdict, especially the new clipboard JNI
  signatures.

## Device proof owed

Copy invite → wait 60 s in-app → paste elsewhere is
empty; copy invite → copy other text in another app →
that text survives past 60 s; copy invite → background
Aether → return after 2 min → clipboard cleared; copy
message → paste within 60 s works; BN note rendering at
360 px. Picker: set 15 s → copy clears in 15 s and
survives restart; copy then switch to Never → copy
survives; copy, wait 40 s, switch to 15 s → clears at
once if unchanged; set 5 min → long message pastes
after 2 min; BN picker row at 360 px (6 chips elide,
48 px targets).
