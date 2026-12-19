# Message / conversation index search performance (2026-12-19)

Closes finding 9 of `performance.md` ("Search decrypts matches
fully"). Code-level audit of `aether-store` search/list paths and
the chat-list search call site; no device profile in this VM, so
costs are stated as operation counts, not timings.

## What was slow / broken

1. **Chat-list search decrypted every matching body per
   keystroke.** `refresh_chat_list` called `session.search()`
   (`Store::search_messages`) and read only `conversation_id`
   off each fully decrypted record.
2. **Bengali whole-word search never matched.** The store
   tokeniser split on bare `is_alphanumeric`; Bengali vowel
   signs/hasant are combining marks, so স্কুলে was indexed as
   fragments no whole-word query could hit (smart search had
   the correct rule; the word index did not).
3. **Per-message transactions.** Index-driven lists/search
   called `get_message` per id — a fresh read transaction and
   key lock per message, per history page, per search.
4. **`list_messages_for_paged` collected every index id** of
   the conversation to take one page from it: O(history)
   allocations for an O(page) answer. Lists also re-sorted
   what the index already returns in send order.
5. **Substring search materialised the whole store twice**
   (ciphertext list + plaintext list via `list_messages`) plus
   a lowercased copy of every body, to keep a page of matches.
6. **Storing a message reopened `word_index` per distinct
   word** (`insert_index`/`remove_index` opened the table on
   every call).

## Fixed

- **Word index v2**: value is now
  `message_id\0conversation_id` (conversation ids are already
  plaintext in `msg_by_conv` keys; nothing new is exposed, and
  keys remain BLAKE3(word), never message text). New
  `Store::search_conversation_ids` answers the chat-list
  search from the index alone — zero bodies decrypted — and
  `refresh_chat_list` uses it. Posting lists intersect
  smallest-first with early exit on an empty list.
- **Whole-script tokenisation** shared with smart search
  (`is_token_char` keeps combining marks/ZWJ inside tokens).
  One-time open-time rebuild (`migrate_word_index_v2`, marker
  `word_index_v2` in the header table, set in the same
  transaction as the rebuild; crash-safe, idempotent, one
  header read once migrated) rewrites v1 fragment entries.
  Legacy bare-id values are still parsed and resolved from
  the record if one ever survives.
- **Batch fetch** `get_messages_by_ids`: one read transaction,
  one key lock, input order preserved, missing ids skipped.
  Used by `list_messages_for`, `list_messages_for_paged`,
  `list_messages_for_before`, `search_messages`. Redundant
  re-sorts dropped (index key order is send order);
  `search_messages` tie-breaks by id so equal timestamps are
  deterministic (was HashSet order).
- **Paged list walks the index range** collecting only the
  page's ids.
- **Substring search streams**: one read transaction, decrypt
  and test one record at a time, keep only matches; ASCII
  bodies match case-insensitively in place with no lowercased
  copy. Peak memory is the match set.
- **Index writes open each table once per message.**
- **Smart search with a conversation filter** (`options` or
  `in:`) scans only that conversation's index range instead
  of the whole store. Unfiltered smart search still scans
  decrypted bodies — prefix/typo/phrase ranking cannot be
  answered by the exact-word index without changing results,
  and that limit stays stated in the module docs.

## Tests

- `search_conversation_ids_and_bengali_whole_words`: Bengali
  whole-word hits, conversation set, AND semantics, empty/
  missing queries.
- `word_index_v2_rebuild_migrates_legacy_entries`: simulated
  v1 store (marker dropped, fragment entry, bare-id value) is
  unsearchable by whole word, reopen rebuilds, second reopen
  is a no-op that keeps answering.
- Existing word-index / substring-paged / conversation-paged
  tests cover the rewritten paths (including offset past the
  conversation's end).

## Hashed trigram substring index (follow-up, 2026-12-19)

The substring half of the limit below is now closed:

- **New `trigram_index` table**: `keyed_blake3(trigram):message_id`
  → `message_id\0conversation_id`, one entry per distinct
  3-character window of the lowercased body, spaces and
  punctuation included (phrase substrings like `"eceipt wor"`
  work). Windows are over `char`s, so Bengali combining marks
  window identically on the body and needle sides.
- **Keyed, not plain, hashes.** A plain BLAKE3 of a
  3-character string is dictionary-reversible from the
  database file alone, and overlapping trigrams would
  reconstruct message text. The hash key is an HKDF subkey
  of the store key (`aether trigram index v1`), so the index
  reveals nothing without the store key. New
  `aether_crypto::hash::blake3_keyed_hex`.
- **`search_messages_paged` with a 3+ character needle**
  intersects the needle trigrams' posting lists
  (smallest-first, shared with the word index), decrypts
  only candidates, and verifies each with the exact
  substring predicate — the index over-approximates (all
  trigrams present in different places) but never
  under-approximates. Results are identical to the scan,
  including order and paging. A 1–2 character needle has no
  trigram and keeps the streaming scan.
- **Maintenance**: put/edit/delete and both backup-import
  paths maintain the index in the same transaction as the
  message write; replace-import clears it with the other
  index tables. Backup export excludes it (derived).
- **Migration**: stores predating the index have no
  `trigram_index_v1` header marker; open builds it once
  from decrypted messages and sets the marker in the same
  transaction (crash-safe, idempotent), exactly like the
  word-index v2 rebuild. First open after upgrade decrypts
  every message once.
- **Rekey rebuilds it** under the new key's subkey in the
  rekey transaction (and sets the marker), so substring
  search never silently empties after a passphrase change.
- **Tests**: phrase/Bengali substrings, trigram false
  positive rejected by verification, short-needle fallback,
  edit/delete move entries, plain-hash prefix absent from
  index keys, legacy-store build on open + second-open
  no-op, rekey same-session + reopen.

## Honest limits

- ~~Substring and unfiltered smart search are still O(store)
  decrypt scans~~ — substring search with a 3+ character
  needle now goes through the trigram index above. Still
  O(store) decrypt scans: 1–2 character substring needles,
  and unfiltered smart search (prefix/typo/phrase ranking
  cannot narrow through the trigram index without changing
  results — a typo match may share no trigram with the
  term; a conversation filter still narrows it).
- The trigram index multiplies index size: up to one entry
  per distinct 3-char window per message (deduplicated per
  message), each key 64 hex chars + message id. Long
  messages pay this on every put/edit. No cap was added
  (unlimited rule); the cost is disk + write time, stated
  here rather than hidden.
- The v2 rebuild decrypts every message once on first open
  after upgrade (same cost class as the existing reaction-key
  migration scan); large histories pay it once.
- Compile/test not locally proven: `cargo test -p aether-store
  --lib search` sat 240 s on the shared build-directory lock
  (parallel agents) with no compiler output. Touched store
  files are `rustfmt --edition 2024` clean. Integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is the
  verdict.
- Device proof owed: type in chat-list search over a large
  history (Bengali and English), confirm matching chats
  appear with no per-keystroke stall, and first-open-after-
  upgrade rebuild time on a real history.
