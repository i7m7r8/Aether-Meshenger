# Store crate audit — performance, security, latest (2026-12-19)

Scope: `crates/aether-store` (`store.rs`, `records.rs`,
`smart_search.rs`, `emoji_sets.rs`, manifest). No feature
removed; every fix below is in the working tree for the
integrator's instant commit+push.

## Security findings fixed

1. **Word index leaked the vocabulary (headline).** v2
   `word_index` keys were plain `blake3(word)` — unlike the
   trigram/typo indexes, which were already keyed. A plain
   hash of a single word is dictionary-reversible from the
   database file alone, so anyone holding the file could
   recover which words appear in messages without the store
   key; typo-index keys/values also carried the plain word
   hash as suffix/value. v3 keys both with a subkey derived
   from the store key (`aether word index v3`).
   `migrate_word_index_v3` rebuilds word+typo indexes once
   on open when the v3 marker is absent (covers v1/v2
   stores), drops the v2 marker, and `rekey` rebuilds the
   word index alongside trigram/typo under the new subkeys
   in the rekey transaction.
2. **Stale index entries on non-replace import.** Overwriting
   a message/media record via `import_all_tables(replace =
   false)` or the streaming `BackupRowWriter` left the old
   record's word/trigram/typo/media index entries in place:
   search kept finding replaced bodies. Both paths now read
   the existing record inside the write transaction
   (`existing_record`) and remove its index entries first;
   duplicate rows in one import behave the same way.
3. **Database file permissions.** `Database::create`
   inherited the umask (typically world-readable). Values
   are encrypted, but index keys (ids, timestamps,
   conversation structure) are not. The file is now chmod
   0600 on Unix after open (best-effort), and a parent
   directory the store creates is 0700; an existing
   directory is untouched.
4. **Plaintext buffers.** Central put/get/list paths,
   message/media import and backup export now hold decrypted
   JSON in `Zeroizing` buffers (`list_raw` returns them), so
   plaintext is wiped on drop instead of lingering in freed
   heap. Record bodies were already redacted/zeroized.
5. **Debug leaks.** `ContactRecord` derived `Debug` printed
   the push endpoint (bearer-style wake address) and safety
   number; `MediaRecord` printed file name and local path.
   Both are manual redacted `Debug` now; the push endpoint
   is zeroized on drop. (TURN credential was already a
   redacted `SecretString`.)

## Performance findings fixed

1. **One mutex serialised every operation.** The store key
   sat behind a `Mutex` held for whole reads, so parallel
   history/search decrypts queued behind each other even
   though redb already serialises writers. It is an
   `RwLock` now: ordinary operations take the shared guard,
   only `rekey` and passphrase key installation take the
   exclusive guard.
2. **`get_media_by_hash` decrypted every media record** per
   lookup (sticker resolution). New `media_by_hash` index
   (`blake3_hex:media_id`), maintained in the same
   transaction as `put_media` (old-hash entry retired on
   re-store), rebuilt by both import paths, built once on
   open for legacy stores (`media_by_hash_v1` marker).
   Lookup is a prefix seek decrypting only candidates, and
   the record's own hash is verified so a crafted
   `:`-containing hash cannot prefix-match another entry.
3. **Index intersection built the first term's whole posting
   set.** `matching_index_entries` now counts posting lists
   without allocating values, intersects from the smallest
   list, and point-probes the others — a common first word
   no longer makes multi-word search hash its entire
   posting list.
4. **Smart-search denominator scanned all message keys**
   (`iter().count()` per search); now table metadata
   (`len()`).
5. **Replace-import cleared tables by collecting every key**
   into a `Vec` first; now `retain`, like the streaming
   path already did.

## Correctness bug fixed

- `APP_STATE` was missing from `init_tables`: a fresh
  store's first `get_app_state` (before any put created the
  table) failed with a table error instead of `None`.

## Latest dependencies (verified against Cargo.lock)

Shipped: redb 5.0.1 (format v3; 2.6.4 is the dev-only
legacy-format test fixture, never linked into the app),
argon2 0.6.0, rand 0.10.5, serde 1.0.230, serde_json
1.0.157, thiserror 2.0.21, zeroize 1.9.2, tempfile 3.27.0
(dev). All match the 2026-12-19 latest-deps audit; no
backdated shipped dependency in this crate. Argon2id
parameters for new passphrase stores remain 64 MiB / t=3 /
p=1 with per-database salt and header-bound canary;
tampered-header parameters are range-checked before
derivation.

## Tests added/updated

- `word_index_v3_rebuild_migrates_plain_hash_entries`:
  simulated v2 plain-hash store rebuilds on open; plain
  hash of a known Bengali word appears in no word/typo
  index key; second reopen is a no-op.
- `media_by_hash_finds_received_sticker` extended:
  crafted `:` hash finds nothing; re-store under a new
  hash retires the old entry.
- `store_audit_fresh_app_state_concurrent_reads_and_import_overwrite`:
  fresh `get_app_state` is `None`; 4 threads × 25
  put+search land all writes without deadlock;
  non-replace import overwrite removes old body/media
  index entries; word search survives rekey + reopen.
- Record Debug redaction test extended to contact push
  endpoint/safety number and media file name/path.

## Honest limits

- Index keys still expose ids, timestamps and conversation
  structure to anyone holding the file (values and search
  vocabulary do not). Full-file encryption (SQLCipher-style)
  remains a separate decision.
- `list_*` APIs still decrypt whole tables by design
  (callers that need one record have `get_*`; chat-list and
  search paths are indexed/paged already).
- ~~Rekey still holds whole-store plaintext (zeroized) in RAM
  for the transaction; streaming rekey is future work.~~
  Fixed by the streaming-rekey slice: rekey and the
  one-time index migrations now hold one key batch plus
  one record (see `store-rekey-streaming.md`).
- Compile/test verdict is the integrated CI run; local
  cargo was contended by parallel agents during this slice.
