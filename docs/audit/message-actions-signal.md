# Message actions — Signal audit

Long-press / ⋯ action sheet audited against Signal Android's
message actions. Solo push: none — integrator includes the
files below.

## Signal action → Aether

| Signal | Aether before | Now |
| --- | --- | --- |
| React (strip) | active emoji set strip | unchanged |
| Reply | row + swipe | unchanged |
| Copy text | **missing** | **Copy message** row (text/reply only), system clipboard (sensitive-marked Android 13+), Signal-style toast "Message copied to clipboard." EN+BN |
| Edit (own text) | row shown for own *media* too, then error | row only own text/reply |
| Forward | row (view-once refused in backend) | unchanged |
| Save to device / Share (attachment) | only small bubble buttons | **Save to device** + **Share file** rows for file/video/video-note, through the existing external-handoff consent sheet (view-once still refused in backend) |
| Pin / Unpin | label always "Pin" (backend toggled) | **Unpin** label when pinned (`MessageItem.pinned` from the pin book, once per refresh) |
| Details | Message journey sheet | unchanged (recorded events only, no invented times) |
| Delete for me / everyone | two-tap rows | unchanged |
| — | Dictionary helper on any kind (media filename gloss) | text/reply only |
| — | fixed sheet heights | height follows shown rows, capped 92% screen |

New hand-drawn icons: `copy`, `share`, `download`
(`ui/icons/*.svg`, wired in `icons.slint`). New strings EN+BN:
`unpin`, `copy-message`, `save-to-device`, `share-file`.
New transient `toast-text` pill (2.5 s auto-clear) — reusable
success feedback; previously success text only rendered in
the sidebar/settings, invisible in chat on phones.

Copy handler (`on_copy_message` in `wire_message_actions`)
refuses tombstones, non-text kinds and empty bodies — a media
file name is never copied as if it were message text.

## Honest remaining gaps

- Reaction strip shows the active emoji set only; no
  "+" full emoji picker from the sheet (Signal has one).
  Sets are user-editable in Settings, unlimited per set.
- ~~No multi-select mode~~ — shipped: sheet **Select** row,
  checkbox rows, copy/forward/delete bar; see
  `message-multi-select.md`.
- No per-message "Remind" (not a Signal core action either).
- Photo messages get Save/Share via the media viewer, not
  the sheet (sheet rows cover file/video/video-note kinds).

## Verification

Static: Slint brace/paren balance 0, no missing `S.*` keys,
all 5 sheet-open sites (⋯ accessible+clicked ×2 layouts +
long-press) set the new gating fields. Integrated
fmt/clippy `-D warnings`/workspace test + Slint generation
(`on_copy_message`, `set_toast_text`, `MessageItem.pinned`)
is the integrator/CI verdict — parallel-agent build-lock
contention as in other slices. Device proof owed: copy a
text message and paste elsewhere; pin then reopen sheet
(Unpin); own photo sheet has no Edit; file sheet Save/Share
shows consent sheet; toast visible and clears.
