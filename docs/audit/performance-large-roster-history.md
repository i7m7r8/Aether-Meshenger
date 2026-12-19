# Performance — large roster / large history (2026-12-19)

Owner directive: nothing capped for legitimate use (Jami-style).
Unlimited rosters/history are only honest if the hot paths are
not quadratic in roster/history size. This slice audited the
refresh/send/call paths for exactly that and fixed every
quadratic or whole-table-decrypt-per-row path found. No caps
were added; display paging (already the groups-screen pattern)
is the only bound, and counts still cover everyone.

## Fixed

1. **One conversation lookup decrypted every roster.**
   There was no `Store::get_conversation`, so finding one
   conversation meant `list_conversations()` — decrypting
   every conversation record, each carrying its whole member
   list. That ran on header refresh, pin state, disappearing
   timer, drafts, folders, forward, schedule, touch-on-send,
   un-archive, unread bump/clear and group-record sync.
   New `get_conversation(id)` decrypts one record; all
   single-lookup callers above use it. Test:
   `get_conversation_reads_one_record_among_large_rosters`
   (10k-member roster beside the target).

2. **Display name decrypted the whole contacts table, per row.**
   `display_name_for` listed all contacts to find one name,
   and it runs per message row and per roster row:
   O(rows × contacts) AEAD decrypts per refresh. Now one
   `get_contact` per call. (The group-header path already
   deduplicated through its cache; this fixes every other
   caller — message rows, channel people, live locations,
   call screens.)

3. **Sending decrypted the whole history.**
   `latest_own_message` (reply attach + linked-device sync,
   after every send) loaded `session.history()` in full.
   Now it pages newest-first through the `msg_by_conv`
   index (`list_messages_for_before`, one page at a time)
   and stops at the first match — the just-sent message is
   on the newest page. A body absent from the conversation
   still scans all pages, in page-sized decrypts. Test:
   `latest_own_message_pages_newest_first` (>1 page, older
   own copy and newer peer copy must not win).

4. **Undelivered-reaction marker decrypted every pending row.**
   Pending reactions fan out one row per group member; the
   message refresh listed all of them to mark one page.
   New `Store::undelivered_reaction_message_ids(page_ids)`
   prefix-scans per displayed message and decrypts only
   those rows. Test: `undelivered_reaction_ids_are_page_scoped`.

5. **Group header joined every member name into one string.**
   Verified count still covers every member (cached against
   roster + contacts generation), but display names are now
   the first member page (50) plus `… +N more` / `… আরও N জন`,
   the same paging the groups screen already used. The
   cached string is page-sized, not roster-sized. Test:
   `group_header_facts_pages_names_on_a_large_roster`.

6. **Quadratic roster diffs.**
   - Group member edit: `draft.contains` / `current.contains`
     in both loops → `HashSet` membership.
   - Member picker: `draft.contains` per contact → set.
   - Equivocation proof `differing_members`: `Vec::contains`
     per member on a host-supplied roster → sets; output
     (sorted, deduplicated) unchanged.
   - Remote pin state: dedupe through a set (peer-supplied
     list, unlimited pins).

7. **Relay-tree assembly was O(roster²).**
   `RelayTree::assemble` rescanned the parent queue for the
   first free slot, then scanned again to decrement it, for
   every participant — depleted parents stayed at the front
   and were rescanned forever. Slots never refill, so the
   front-most free parent is found by popping depleted
   fronts: O(roster), and the parent sequence — hence the
   exact tree shape every phone computes — is unchanged
   (mixed-version neighbours still agree). Test:
   `fifty_thousand_participants_still_bounded`, plus the
   existing determinism/repair tests. Standalone
   `rustc --test relay_tree.rs`: **8/8 pass** (50k build
   included in the 2.4 s suite).

8. **Chat list derived the row peer twice** (two roster scans
   per row per refresh) → once.

## Already good (verified, not changed)

- History UI pages (`list_messages_for_before`, 60/page) into
  a virtualized `ListView`; chat list decrypts only the last
  message per chat; group header facts are cached with
  contacts-generation invalidation; channel subscribers are
  `BTreeSet`s; reactions/media/word lookups are index-prefix
  scans; group fan-out is linear per member by design
  (serverless — bandwidth, not CPU, is the bound).

## Remaining honest bounds (next slices, in impact order)

1. **Chat-list search decrypts every matching message** to
   learn its conversation id (`session.search`). Needs a
   message→conversation index (or conversation ids in the
   word index) with backfill for existing stores.
2. **Whole-list surfaces still build whole models**: channel
   people/pending, contacts, group picker, call roster text.
   Model construction is linear now, but delegates exist for
   every row off-screen (Flickable + `for`). Virtualize or
   page like the message list.
3. **`list_conversations()` on presence/chat refresh** is
   linear in chats but decrypts every roster to derive row
   peers/badges. A roster-free conversation summary record
   (or a peer/badge cache keyed like the header cache)
   removes roster size from chat-list cost entirely.
4. **Verified-count cache miss** still reads each unique
   member's contact once — inherent to an exact count;
   only the first open of a huge group pays it.

## Verification limit

Integrated compile/test not locally proven: cargo was
blocked on the shared build-directory lock by parallel
agents (110 s, no compiler output), and `rustfmt --check`
on the 30k-line `aether-app/src/lib.rs` was OOM-killed
twice under parallel load — the integrator must run
fmt/clippy `-D warnings`/workspace test at push and format
lib.rs hunks there. Small touched files are rustfmt
edition-2024 clean. Relay-tree tests pass standalone (8/8,
above). No solo push was made.
