# Search filter chips (sender / date / kind)

Signal-style filter bar under the chat-list search pill:
**From** (All / Me / Others), **Date** (Any date / Today /
This week / This month / This year), **Type** (All / Text /
Media / Voice / Files / Polls / Location), plus Clear
filters when any chip is active. EN + BN strings, tab role
with selected state, 36px chips in one scrollable row.

## Behaviour

- Chips are message filters: a conversation shows only if
  it holds a message passing every active chip (and the
  typed query, when present). A title match alone does not
  bypass active chips.
- Filters work with an empty search box (browse "voice
  notes this week"), like Signal.
- Date chips are since-bounds: Today = UTC day start
  (matching the app's date-separator labels), then rolling
  7 / 30 / 365-day windows.
- Kind chips group stored kinds: Media = image/photo/
  video/gif/sticker, Location = live_location.
- Sender also accepts a specific peer id in the resolver,
  ready for a contact picker; the chip bar ships Me/Others.
- Empty state and Clear search account for active chips.

## Implementation

- `crates/aether-app/src/search_filters_app.rs` — pure
  predicate + conversation resolver. With a query it rides
  `Store::smart_search_messages`, pushing sender-me /
  kind-text / date bounds into `SmartSearchOptions` and
  post-filtering the rest exactly. With filters only, it
  scans `list_messages` once per change (no index carries
  sender/kind/date; the store documents the same fallback).
  No result cap.
- `refresh_chat_list` uses the resolver only when a chip
  is active; the plain per-keystroke path stays the word
  index (`search_conversation_ids`), unchanged.
- UI: `search-sender-filter` / `search-date-filter` /
  `search-kind-filter` properties in `app.slint`, chips set
  the code and re-run `search-chats()`.

## Honest limits

- Results filter the chat list; there is no per-message
  results list with snippets yet (smart search already
  returns snippets — a results surface is the follow-up).
- Media with no caption/filename body cannot match a typed
  query (body-only ranking); kind-only browsing finds it.
- Filter-only browsing decrypts the store per change;
  large histories may feel it. A sender/kind/date index
  would remove the scan.
- "Today" is UTC, consistent with existing date labels,
  not local midnight.

## Verification

Pure predicate tests (sender/date/kind/AND-combination)
pass standalone; module rustfmt edition-2024 clean; Slint
brace/paren balance 0; all `S.search-filter-*` keys present
EN+BN. Integrated fmt/clippy `-D warnings`/workspace test
+ Slint generation (`get_search_*_filter`) and two-phone
proof (each chip, combined, BN 360px) owed at integration.

## Per-message snippet results (follow-up, done)

- Signal-style "Messages" section under the chat rows:
  every matching message, newest first, no cap, virtualized
  ListView. Row = avatar, chat name, time, `sender: snippet`
  with the matched term bold/accent (snippet split
  before/match/after in `search_filters_app::snippet`,
  char-boundary safe for Bengali combining marks).
- One resolver pass (`matching_messages`) feeds both the
  chat rows and the snippet results, so they cannot
  disagree. Plain query now also rides smart search
  (indexed; typo/prefix hits included) instead of the
  word-index-only conversation set.
- Tap opens the chat and jumps to the message: the paged
  window grows (doubling, uncapped) until the target loads,
  scroll anchors on its row, accent border highlights it
  until a plain chat open clears it.
- EN+BN header ("Messages"/"বার্তা") + result count;
  accessible label carries chat, sender and full snippet.
- Honest limits: snippet highlights the first/longest term
  hit only; typo matches show an unhighlighted snippet;
  jumping to a very old message decrypts the grown window.

## Sender contact picker (follow-up, done)

- "Contact…" chip beside All/Me/Others opens a picker
  panel under the chip row: search contacts by name (or
  peer id), virtualized list, tap sets the sender filter
  to exactly that peer id and the chip shows their name
  with selected state; the picked row carries a check.
- Picking All/Me/Others or Clear filters resets the
  contact selection; empty picker shows "No contacts
  match" EN+BN. No cap on contacts listed.
- Resolver pushdown: a picked peer id now goes into
  `SmartSearchOptions.sender_id` like `me` (only `others`
  still post-filters), exactness unchanged.
- Honest limits: picker lists saved contacts only (a
  group member who is not a contact cannot be picked,
  though their messages still match Others); blocked
  contacts remain pickable (their old messages are still
  searchable). Device proof owed: pick contact, combined
  with query/date/kind, BN 360px panel.
