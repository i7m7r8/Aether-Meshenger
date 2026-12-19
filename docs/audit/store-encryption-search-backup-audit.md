# aether-store audit: encryption / search / backup (2026-12-19)

Fixed in tree:
- Backup import typed-validates every table + key==record identity (legacy pending-reaction key accepted), duplicate keys rejected in `import_all_tables`, streaming writer poison flag (ignored `write_row` error cannot commit a partial/wiped restore). Regression test `backup_import_rejects_poisoned_rows_and_ignored_errors`.
- Concurrent put/delete/media/status races: old record now read inside the write transaction (`put_message`, `delete_message`, `put_media`, `delete_media`, `update_message_status` atomic read-modify-write); stale indexes / resurrection / lost edit closed.
- Phrase matching is token-adjacency (was substring; indexed ≠ scan). Bengali danda no longer a token char. Bengali canonical folding (য়/ড়/ঢ়, ো/ৌ) in tokens, word/trigram indexes and substring needle. Test `danda_bengali_normalization_and_phrase_adjacency`.
- Header: canary + records must decrypt (rolled-back header cannot mix keys); mode/canary-length strict; Argon2 floor 19 MiB/t=2, ceiling 128 MiB/t=6/p=4; empty passphrase rejected; same-key rekey seals the new header (passphrase→explicit conversion works); Unix 0600 chmod failure is fatal; decrypted JSON zeroized at remaining sites; `put_message` JSON zeroizing.

Known limits (not fixed here):
- Rekey/legacy migration: redb copy-on-write leaves old-key ciphertext in free pages until reuse; no compact/secure-erase (needs `&mut Database` restructure). Rekey guarantees live tree only.
- No passphrase rotation API (rekey seals explicit header only); no DB/generation binding in AAD (rollback of same table:key decrypts); index tables unauthenticated; header-row deletion still locks passphrase open (records intact, explicit-key open reseals).
- Search: no snapshot consistency across index lookups; delimiter injection if ids contain `:`/`\0` (app ids are UUID/hex); stale indexes never repaired (no rebuild API; same-key rekey now seals header but does not rebuild); one corrupt message bricks search; index amplification / limit-does-not-bound-work / query quadratic paths uncapped (unlimited-by-design tension); snippet whole-body.
- Backup: `export_all_tables` returns non-zeroizing plaintext map (streaming path preferred); no completeness attestation for replace (empty producer commits empty — caller preview guards); callback reentrancy deadlock undocumented in API docs; `local_path` imported verbatim (app layer rebases); no row-size/count caps.
