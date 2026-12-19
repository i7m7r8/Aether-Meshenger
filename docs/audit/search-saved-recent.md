# Saved searches + recent searches

Telegram-style search history for the chat-list search box:
while the box is idle, **Saved searches** (pin icon) and
**Recent searches** (clock icon) sections sit under the
filter chips; while a search is active, a **Save this
search** row appears instead (turning into "Saved ✓" when
the current spec is already saved). EN + BN strings,
accessible labels on every row/action, 44px action targets.

## Behaviour

- A search is a whole spec — query text plus sender / date /
  kind chip codes, including a picked contact's peer id and
  display label. Applying a row restores all of it exactly
  and re-runs the live search; filter-only browses (no
  query) save and restore too.
- Recents record only on commit — Enter in the search
  field, opening a snippet result, opening a chat while a
  search is active, or saving — never per keystroke, so
  prefixes do not pollute the trail.
- Dedupe is by spec identity (query case-insensitive,
  chips exact, contact label is presentation only),
  most-recent first, use count tracked. No count cap on
  either list.
- Saved searches can be created from the current search or
  pinned from a recent, renamed inline (empty name falls
  back to the query/filter label), and deleted. Recents
  delete individually or clear-all; clearing recents never
  touches saved searches.
- Row label is the name/query/filter summary; detail is
  the filter summary (e.g. "From: Alice · This week ·
  Media" / "প্রেরক: Alice · এই সপ্তাহ · মিডিয়া"). A picked
  contact whose label was lost shows a short peer id,
  never a fake name.

## Implementation

- `crates/aether-app/src/search_history_app.rs` — spec /
  book logic + persistence in the encrypted store
  (`app_state` key `search_history_v1`), like emoji
  recents: search terms can be as sensitive as message
  text, so no plaintext side file; they leave the device
  only inside the ratchet-sealed linked-device frame.
- Linked-device sync (`SyncSearchHistory` frame,
  capability `saved_search_sync`): every local mutation
  (commit/save/pin/rename/delete/clear/apply) and link
  approval sends a book snapshot to own devices only.
  Receivers merge per entry — last-writer-wins by
  `updated_millis`, delete tombstones (id + spec
  identity) and a clear-recents watermark stop stale
  snapshots resurrecting entries, specs re-normalised,
  no echo frame. A peer sending this frame is dropped. Unknown date/kind codes are dropped on
  normalise, never restored as silent no-op filters.
- `lib.rs` — `refresh_search_history` in the chat-list
  cascade, commit hooks on Enter / result tap / chat
  open, apply/pin/rename/delete/clear callbacks.
- `ui/app.slint` — `SearchHistoryItem`, saved/recent
  models, sections + rename panel; `ui/strings.slint` —
  10 new EN+BN strings.

## Honest limits

- Typing a query, reading results, and clearing without
  Enter/result/chat-open records nothing — deliberate
  (keystroke trail would be noise), but a pure
  "glance and clear" search is not remembered.
- Sync is best-effort live fan-out like other self-sync:
  a device offline for every mutation catches up on the
  next mutation or link approval snapshot, not from a
  server. Clock skew between own devices can make LWW
  pick the wrong rename; deletes use the same clock.
- Saved sender label is a snapshot; a contact renamed
  later keeps the old label on the row until the search
  is re-committed (peer id identity is unaffected).

## Verification

Book logic standalone rustc harness: 4/4 tests pass
(normalise, dedupe-to-front, save/pin/rename/delete/
clear, EN/BN labels). Module rustfmt edition-2024 clean;
Slint brace/paren balance 0; all new `S.search-*` keys
present EN+BN and used. Integrated compile/test not
proven locally (parallel build-lock contention + `/tmp`
full); integrator fmt/clippy `-D warnings`/workspace
test + manual CI is the verdict, especially generated
names (`SearchHistoryItem`, `set_saved_searches`,
`on_apply_search_history`, …). Device proof owed: commit
via Enter/result, apply restores chips, pin/rename/
delete/clear, BN 360px rows.
