# Message multi-select (Signal)

Solo push: none — integrator includes the files below.

## What shipped

- Entry: long-press / ⋯ action sheet gains a **Select** row
  (hidden for tombstones), entering select mode with that
  message already selected — Signal's flow.
- Rows: leading checkbox circle (accent-filled + check when
  selected), accent bubble border, tap or long-press toggles,
  swipe-to-reply and the per-message ⋯ are off while
  selecting. Accessible checkbox role + checked state.
- Inner buttons blocked while selecting (Signal): a
  topmost shield GestureArea covers the bubble in select
  mode, so image/video open, voice + chapter play,
  video-note play, file Open/Share/Save and poll vote/close
  cannot fire — any tap/long-press on the bubble toggles
  the row instead, and vertical scroll still works. Each
  inner TouchArea also carries `enabled: !selection-active`
  (poll vote: `!msg.poll-closed && !selection-active`) so a
  screen-reader action cannot bypass the shield; the shield
  itself is an accessible checkbox with checked state. The
  retry/send-now chip below the bubble toggles selection
  while selecting instead of sending.
- Selection bar above the list: ✕ clear, live "N selected"
  (EN+BN), copy / forward / delete icon buttons (44px,
  labelled). Copy dims when the selection has no text body.
- Delete is two-step: trash arms **Delete for me** and,
  only when every selected message is own and not deleted,
  **Delete for everyone**, plus Cancel.
- Copy: text/reply bodies only, chronological order, joined
  with newlines, sensitive-marked clipboard, count toast.
  Media file names and tombstones never copy.
- Forward: reuses the existing chat picker (banner now shows
  the count) and the stripped/renamed forward path per
  message, chronological. View-once media is refused per
  message and counted in the result toast — never sent,
  never silently dropped.
- Delete for me syncs to own linked devices through the
  existing path; delete for everyone re-checks the
  all-own gate in Rust before sending any delete frame.
- The selection is bound to one conversation: switching
  chats clears it in `refresh_messages_inner`, so it can
  never act on another chat's messages. No selection cap.

## Files

- `crates/aether-app/src/message_select_app.rs` (new:
  selection state, summary gates, callbacks, 2 unit tests)
- `crates/aether-app/src/lib.rs` (module, two `AppState`
  fields + both constructions, wire call, `selected` row
  marking + bar sync in refresh, multi-forward in
  `on_forward_to_chat`, picker count on single/cancel)
- `crates/aether-app/ui/app.slint` (`MessageItem.selected`,
  selection properties/callbacks, bar + delete row,
  checkbox, gesture gating, sheet Select row + height,
  forward banner count)
- `crates/aether-app/ui/strings.slint` (8 EN+BN strings)

## Verification / honest limits

- `message_select_app.rs` rustfmt edition-2024 clean;
  selection toggle/clear logic 2/2 pass in a standalone
  rustc harness extracted from the module.
- Slint brace/paren balance 0 in both UI files, no missing
  `S.*` keys, every new callback/property name matched
  between Slint and Rust by script.
- Integrated compile/test **not** locally proven:
  `cargo check -p aether-app --lib` blocked 240 s on the
  shared package-cache/build-directory lock (parallel
  agents), no compiler output. Integrator/CI must run
  fmt/clippy `-D warnings`/workspace test, especially Slint
  generation (`MessageItem.selected`, selection setters,
  `on_start_message_selection` etc., checkbox
  `accessible-checked`).
- Forward picker still needs a chat tap in the list (same
  as single forward; on narrow phones that means going
  back to the chat list — the banner stays up).
- Device proof owed: select 3 mixed messages, copy and
  paste; forward 2 + 1 view-once (count toast); delete
  for me vs everyone gating with a peer message selected;
  switch chat mid-selection (clears); 360px BN bar;
  in select mode tap voice play / poll option / file Open
  (must toggle, never play/vote/open), scroll the list,
  and toggle via screen reader.
