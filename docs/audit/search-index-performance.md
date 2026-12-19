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

## Deletion-variant typo index (follow-up, 2026-12-19)

The unfiltered smart-search half of the limit below is now
closed for the common case:

- **New `typo_index` table**, vocabulary-level:
  `keyed_blake3(deletion_variant):blake3(word)` →
  `blake3(word)`, one entry per distinct deletion variant
  of every distinct body token that can typo-match
  (4–6 chars: one-deletion variants; 7–24 chars:
  two-deletion variants). Keyed like the trigram index —
  short variants are dictionary-reversible under a plain
  hash and a word's variant set would reconstruct it; the
  word-hash suffix is the same plain `blake3(word)` the
  word index already exposes. Vocabulary-level is the
  storage decision that matters: a word repeated in a
  thousand messages carries its variants once, where a
  per-message posting design would pay 29 entries for
  every 7-char token in every message. Removal is
  conditional — a word's variants drop only when its last
  word-index posting goes (range seek + one item per
  distinct token on delete/edit), so shared vocabulary
  keeps its nomination and deleted vocabulary does not
  linger as hashes.
- **Candidate nomination is a superset of every match
  kind**, so ranking the candidates returns identical
  results to scanning: exact via the word posting;
  prefix/substring (3+ char term) via trigram
  intersection (the body contains the term, hence all
  its trigrams); typo (5+ char term) via the
  deletion-variant theorem — strings within `k` edits
  share a string obtainable by deleting at most `k`
  chars from each, so the term variants' entries name
  every word that could typo-match, and those words'
  postings nominate the messages; phrase via the longest
  phrase token's word posting. Only nominated records
  are decrypted. Rarity weights are computed over the
  whole filtered universe from index document
  frequencies and the message/conversation count, not
  over the candidate subset, so scores and order match
  the scan exactly (asserted query-by-query in
  `indexed_store_search_matches_scan_exactly`, including
  a typo with no shared trigram, a two-edit typo, a
  Bengali typo, phrase-with-punctuation, exclusion,
  conversation filter and limit).
- **Scan fallback stays, honestly**: sender/kind/date
  filters (no index carries them and rarity is defined
  over the filtered universe) and terms longer than 22
  chars (they could typo-match a token past the 24-char
  indexed bound; variant count is quadratic in token
  length, so pasted hashes/base64 runs must not blow up
  the index — the bound limits the index, never the
  search). Filter disagreement (options vs `in:`/`from:`/
  `kind:`) now returns empty without decrypting.
- **In-memory ranking** (documents, and the scan
  fallback) no longer runs Levenshtein per message per
  token: term matching is computed once per distinct
  vocabulary token (`TermMatcher`), the DP is banded
  with the length check before allocation (the old code
  collected both strings into `Vec<char>` for every
  token of every message before rejecting on length),
  phrase needles and normalised fields are built only
  for phrase queries, and the frequency bonus counts
  only the query term instead of building a per-message
  count map over every token.
- **Maintenance**: put/edit/delete and both
  backup-import paths maintain the index in the same
  transaction as the message write; replace-import
  clears it with the other index tables. Backup export
  excludes it (derived). Migration and rekey mirror the
  trigram index: `typo_index_v1` header marker, one-time
  build on open for legacy stores, rebuild under the new
  subkey in the rekey transaction.
- **Tests**: indexed-vs-scan equivalence (ids, scores,
  breakdowns, matched terms) across 13 queries × 5
  option sets; edit/delete/shared-vocabulary tracking;
  legacy-store build on open + second-open no-op + rekey
  same-session and after reopen; plain-hash variant
  prefix absent from index keys; banded DP vs naive DP
  exhaustive over {a,b,c} strings to length 5; deletion
  variants always meet within the typo budget over
  2,000 mutated terms. The banded DP and variant theorem
  were also verified standalone with `rustc` (exhaustive
  364-string DP comparison; variant intersection over
  111,213 within-budget term/token pairs), since
  integrated cargo was lock-starved by parallel agents.

## Honest limits

- ~~Substring and unfiltered smart search are still O(store)
  decrypt scans~~ — substring search with a 3+ character
  needle goes through the trigram index above, and smart
  search nominates candidates through the word, trigram
  and typo indexes. Still O(store) decrypt scans: 1–2
  character substring needles, and smart search with
  sender/kind/date filters or a term longer than 22
  chars (conversation filter still narrows those). A
  typo term built on a common suffix (e.g. `-tion` words)
  can nominate many candidate words and messages; the
  index over-approximates there and ranking verifies, so
  worst-case smart search is still scan-class, just with
  the constant moved to candidate decryption.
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
  (parallel agents) with no compiler output; the typo-index
  follow-up's `cargo check -p aether-store` likewise timed
  out on the lock (standalone `rustc` proof for the DP and
  variant theorem is recorded above). Touched store files
  are `rustfmt --edition 2024` clean. Integrated
  fmt/clippy `-D warnings`/workspace test + manual CI is the
  verdict.
- Device proof owed: type in chat-list search over a large
  history (Bengali and English), confirm matching chats
  appear with no per-keystroke stall, and first-open-after-
  upgrade rebuild time on a real history.

## Update 2026-12-19 — word index v3 (keyed)

The v2 word index above used plain `blake3(word)` keys,
dictionary-reversible from the database file alone. v3
keys word hashes (and typo-index word identifiers) with a
store-key subkey; `migrate_word_index_v3` rebuilds both
indexes on open for pre-v3 stores and rekey rebuilds them
under the new subkeys. See `store-crate-audit.md`.
