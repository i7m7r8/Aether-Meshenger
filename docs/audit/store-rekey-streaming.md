# Store rekey streaming — memory audit (2026-12-19)

Scope: `crates/aether-store/src/store.rs` whole-store passes.
No feature removed; changes are in the working tree for the
integrator's instant commit+push (whole `aether-store` crate
in one chunk, per the chunk-push lesson).

## Finding

`Store::rekey` held the **whole store's plaintext in RAM**:
`list_raw` first collected every ciphertext of a table, then
every decrypted JSON, and rekey accumulated all 15 value
tables before opening the write transaction. The buffers
were `Zeroizing`, but peak memory grew with total history —
on a phone with years of messages, setting a passphrase (or
any key rotation) could OOM exactly when the user is trying
to secure the store. The one-time index migrations had the
same shape (`list_messages()` / `list_media()` decrypted the
whole table to rebuild an index), and the pending-reaction
key migration held every row plus a cloned copy of each row
it moved.

## Fix

- **Streaming rekey.** Inside the same single write
  transaction, each value table is walked in bounded key
  batches (`STREAM_BATCH_KEYS = 128`, keys only — plaintext
  ids already clear in the file). Each record is decrypted
  with the old key, re-encrypted under the new key and
  written back under the same key before the next record is
  touched. The word/trigram/typo indexes are cleared up
  front and refilled one message at a time as the messages
  table streams past; the header (and index markers,
  including dropping the superseded v2 marker) seals in the
  same transaction. Peak memory is one key batch plus the
  largest single record, independent of store size.
- **Atomicity is unchanged, by rollback instead of
  pre-decryption.** Any failure mid-stream — a value that
  does not decrypt under the current key, a message that
  does not parse for the index rebuild, a write error —
  drops the transaction uncommitted: every rewritten table,
  the cleared indexes and the header roll back to the old
  key, and the in-memory key swaps only after commit. This
  is covered by a dedicated rollback test (below), because
  it is the property the old decrypt-everything-first shape
  provided.
- **Streaming index migrations.** `migrate_word_index_v3`,
  `migrate_trigram_index_v1`, `migrate_typo_index_v1` and
  `migrate_media_by_hash_v1` now stream records through
  `for_each_record_in_txn` (same key-batch walk, one record
  at a time) inside their rebuild transaction, holding the
  key guard for the whole rebuild so subkeys cannot be
  rekeyed away mid-stream.
- **Streaming pending-reaction migration.** Rows move one
  at a time inside the write transaction; a moved row
  inserted ahead of the cursor is visited once and
  recognised as already per-member. Nothing to move drops
  the transaction uncommitted, so the common open still
  writes nothing.
- **`list_raw` no longer double-holds.** It decrypts through
  the iterator instead of collecting all ciphertext first;
  the `list_*` APIs still materialise their return value by
  design.
- **`export_all_tables` streams rows in** through
  `for_each_backup_row`; peak is the returned snapshot plus
  one record, not the snapshot plus a second whole-table
  plaintext copy. Empty tables are still present in the
  map, as before.

## Tests added

- `rekey_streams_across_key_batches_and_rebuilds_indexes`:
  273 messages (more than two key batches) plus app-state;
  rekey preserves every record, word search and trigram
  substring search answer under the new key, reopen with
  the new key works, the old key is rejected; then the v3
  marker and word index are dropped and the next open's
  streaming migration rebuilds search across batches.
- `rekey_failure_rolls_back_whole_store`: corrupt
  ciphertext under a key sorting after 133 good messages,
  so failure lands after earlier batches were rewritten and
  indexes cleared in-transaction; rekey errors, records and
  search remain readable under the old key in-session and
  after reopen, and the new key does not open the store.

## Honest limits

- One record's ciphertext + plaintext (zeroized on drop)
  and its index keys are still held at once; a single
  pathological record (for example a multi-megabyte text
  body) bounds the peak, as it does on every read path.
- `list_*` / `export_all_tables` / `import_all_tables`
  still materialise by API design; streaming counterparts
  exist for backup (`for_each_backup_row` /
  `import_backup_rows`).
- The write transaction itself still grows with the store
  on disk (redb copy-on-write pages) — that is storage,
  not RAM, and is what makes the rollback atomic.
- Local verification (2026-12-19): `cargo test -p
  aether-store --lib rekey` **9/9 pass** (including both
  new tests); the migration/export filter set
  (`word_index trigram typo media_by_hash pending_reaction
  export_import legacy_hkdf store_audit`) **16/16 pass**;
  touched files rustfmt edition-2024 clean. Four compile
  errors from parallel slices that blocked the first run
  (missing `ReadableTableMetadata` import, double-wrapped
  `Zeroizing` legacy key, two `MessageRecord` partial moves
  after its `Drop` impl) were fixed in passing, as were
  two `unused_mut`/`unused_variables` warnings.
  `cargo clippy -p aether-store --all-targets --
  -D warnings` still reports 10 pre-existing errors from
  parallel slices (collapsible-if ×3 in `smart_search.rs`,
  `needless_pass_by_value` on the by-value `Zeroizing` key
  APIs `open`/`open_unverified`/`rekey_with_header`,
  type-complexity + too-many-lines + single-match-else in
  `smart_search_index_candidates`, unfulfilled
  `result_large_err` expectation) — none in the streaming
  code; the by-value key APIs are a deliberate ownership
  design for the secret-API slice to adjudicate. Full
  workspace clippy/test + manual CI remains the verdict.
