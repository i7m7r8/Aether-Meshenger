# Profile/account archive filter — backup/export payload audit

## Resolution (2026-12-21, archive-filter slice)

The conflict between this audit ("no archive filter anywhere")
and slice5 ("`archive_row_allowed` caller in
`backup_stream_app`") resolved as: slice5's filter existed on
the streaming **export** path only — the store API
(`export_all_tables` / `for_each_backup_row`), every import
path and legacy v1–v3 import still leaked verbatim, which is
what the `known_leak_*` tests pinned.

Implemented: canonical filter in
`crates/aether-store/src/archive_filter.rs` (slice5's table
moved there, expanded, re-exported from
`aether_messaging::linked_devices`), applied by the store on
export (`for_each_backup_row`, hence `export_all_tables`) and
import (`import_all_tables`, `BackupRowWriter`), plus meta
scrub on streaming export/import and legacy payload scrub at
decrypt. Never-export: `push_state` (incl. VAPID/subscription
private keys) and all `push_*`, `app_lock_pin`, the
linked-device book and all `linked_*` sync books,
`peer_device_lists`, passphrase keys; fields scrubbed
recursively: peers' `push_endpoint` (policy: bearer wake
addresses excluded, re-learned after restore), TURN
URL/username/credential together (re-enter on new device),
`device_id`/`own_device_id`, `local_path`/`file_path`
(archive paths never trusted on import, even if a file
coincidentally exists there). Documented keeps: safety
numbers, media file names, `prekey_store`,
`registration_lock`, known-peer invites/candidates, unknown
history app-state keys (incl. slice13 `slice13_avatar:<hash>`).
`known_leak_*` tests flipped to exclusion assertions with
exact row counts; old-archive import pinned in
`backup_stream_app` tests. The audit below is the pre-fix
record.

Extra sub-slice H, 2026-12-21. Read-only audit of backup/export
payload construction plus characterisation tests in
`crates/aether-store/tests/archive_filter.rs`. No production
code was changed by this slice; leaks below are for the
coordinator to route (settings/profile and linked-devices
files were owned by other slices at audit time). Line numbers
are as read on 2026-12-21 and may drift under parallel slices.

## Headline

**There is no archive filter anywhere in the backup path.**
The store exports every value-table row verbatim, and the app
seals that stream as-is. The backup file is
passphrase-encrypted (Argon2id-derived key, ChaCha20-Poly1305
chunks, `backup_stream_app.rs`), so nothing here is plaintext
on disk — the exposure is (a) what a decrypted archive
contains, and (b) what a restore resurrects verbatim on a
*different* device, including device-bound registrations and
private keys that should be regenerated, not transplanted.

## Payload construction (verified)

- `Store::for_each_backup_row`
  (`crates/aether-store/src/store.rs:3483`) streams decrypted
  JSON for all 17 `VALUE_TABLES` (`store.rs:76`), including
  `app_state` (`store.rs:65`). No table, key, or field filter.
- `Store::export_all_tables` (`store.rs:3316`) is the same
  stream materialised; legacy import and the registration-lock
  gate read it.
- `export_streaming` (`crates/aether-app/src/backup_stream_app.rs:465`)
  writes each row's JSON unchanged into the sealed stream.
  The meta record additionally carries `identity.to_hex()`
  (`backup_stream_app.rs:385`, intentional — restore *is*
  identity transplant), the full `SettingsRecord`
  (`:386`, duplicating the settings row, TURN credential
  included) and `ExtraSettings` (`:387`; audited field by
  field — no passphrase, device id/name, or path fields).
- Import applies no filter either. The single rewrite is
  media `local_path`: repointed at the restored file, or
  nulled when the bytes were not embedded **and** the old path
  does not exist on this device (`backup_stream_app.rs`
  media-row branch, ~:1131). A coincidentally existing path
  on the new device is kept, pointing the record at an
  unrelated file.

## Never-export findings

Severity is judged inside the encrypted-archive threat model:
passphrase holder + restore-onto-new-device, not a plaintext
leak.

| # | Field(s) | Where | Severity |
|---|----------|-------|----------|
| 1 | Own push registration: UnifiedPush token + endpoint, FCM token, GMS VAPID **private key**, subscription **private key**, auth secret, endpoint generation — `app_state["push_state"]` | `crates/aether-push/src/state.rs:34,41,44,51,54,57`; stored `crates/aether-app/src/lib.rs:3043,3165`; exported via `store.rs:76,3483` | **High** — device-bound private keys/registration transplanted; restored device shares the old subscription, generation counter rolls back |
| 2 | Linked-device book incl. `own_device_id`, device names/platforms — `app_state["linked_devices"]` (+ `peer_device_lists`, `linked_revoked_devices`, sync books) | `crates/aether-app/src/linked_devices_app.rs:65,181` | **Medium** — restored device claims the old device's slot/identity in the list (slice5 territory; report only) |
| 3 | Peers' push endpoints (bearer wake addresses) + safety numbers in every contact row | `crates/aether-store/src/records.rs:97,114` | **Medium** — third-party bearer tokens in the archive; stale after peer rotation. Arguably needed for restore reachability; coordinator decision |
| 4 | App-lock PIN verifier (Argon2id) — `app_state["app_lock_pin"]` | `crates/aether-app/src/app_lock_app.rs:30,125` | **Low–Medium** — offline PIN guessing if archive passphrase falls; a screen-lock verifier has no business on a new device |
| 5 | TURN username + credential (`SecretString` at rest, plaintext JSON in archive, twice: settings row + meta) | `records.rs:484`; `backup_stream_app.rs:386` | **Low–Medium** — portable credential; may be intentional, but undocumented as such |
| 6 | Media `local_path` (absolute path: username, dir layout) + `file_name` in every media row | `records.rs:430` | **Low** — path disclosure inside archive; import keeps coincidentally-existing paths (above) |
| 7 | Prekey store **including secret keys** — `app_state["prekey_store"]`; registration-lock verifier — `app_state["registration_lock"]` | `crates/aether-messaging/src/prekeys.rs:986`; `crates/aether-app/src/rendezvous_app.rs:54` | **Intentional, name it** — same class as identity hex in meta: needed for restore continuity / restore gate. Documented for reg-lock, not for prekeys |

## Verified exclusions (hold today, pinned by tests)

- Store header (Argon2id salt/params, key-check canary) and
  all index tables (`msg_by_conv`, `word_index`,
  `trigram_index`, `typo_index`, `media_by_conv`,
  `media_by_hash`) are **not** in the payload — exactly the
  17 value tables, on both the materialised and streaming
  paths.
- Backup passphrase: never stored. Auto-backup passphrase:
  kept outside the store in `auto-backup-passphrase.sealed`,
  sealed with the store key
  (`crates/aether-app/src/auto_backup_app.rs:58,115`), so it
  cannot ride the row stream. No `passphrase` / `store_key` /
  header field name appears in a fully seeded export.
- Chat export is a separate, already-audited path
  (`docs/audit/chat-export-privacy.md`): no ids, file names,
  local paths, or hashes. Not re-audited here.

## Avatar EXIF-strip / 256px claims — verified in code

`settings_profile_app.rs` (slice13-owned, read-only here):

- `AVATAR_MAX_EDGE = 256` (`:57`); `process_avatar` (`:427`)
  decodes JPEG/PNG/WebP/GIF-first-frame with allocation
  limits, applies JPEG EXIF orientation (`:439` area),
  centre-crops square, downscales to ≤256px (stepping
  256→192→128 to fit the 128 KiB cap, `:452`), re-encodes
  from pixels (JPEG q82/68/54, or PNG when alpha present) —
  re-encode alone drops EXIF/XMP/comments — then runs
  `aether_media::strip_media_metadata` as a second pass
  (`:481`).
- Existing unit test (`:1619-1646`) feeds an 800×600 JPEG
  with an `Exif\0\0GPS-SECRET-MARKER` APP1 segment and asserts
  the marker is gone and both edges are ≤256.
- Caveats: orientation is read from JPEG only (PNG/WebP
  orientation metadata is dropped with the re-encode, so a
  rotated PNG avatar may display unrotated — cosmetic, not a
  leak); if the second-pass strip errors, the freshly encoded
  bytes are used unstripped (`:481` fallback) — still safe,
  since the encoder never saw the source metadata.
- Avatar bytes are cached in `app_state` under
  `slice13_avatar:<hash>`, so they are inside the backup
  archive like every other app-state blob. That is the user's
  own processed (stripped, ≤256px) avatar — acceptable, but
  it means the archive filter, when built, must not treat
  unknown app-state keys as automatically safe or unsafe;
  it needs an explicit key policy.

## Tests

`crates/aether-store/tests/archive_filter.rs` (public API
only):

- `export_excludes_store_header_and_index_tables`,
  `streaming_backup_rows_exclude_header_and_indexes_too`,
  `export_contains_no_passphrase_or_store_key_fields` —
  exclusions that hold today.
- `known_leak_contact_push_endpoint_and_safety_number_exported`,
  `known_leak_media_local_path_and_file_name_exported`,
  `known_leak_turn_credential_exported`,
  `known_leak_device_bound_app_state_blobs_exported_verbatim`,
  `known_leak_import_restores_never_export_fields_verbatim` —
  characterisation pins for findings 1–6. They assert the
  current leaky behaviour so it is regression-visible; a
  filter landing **must** flip them to exclusion assertions
  in the same change (their failure messages say so).

## Recommended fix shape (coordinator)

Filter at export in `for_each_backup_row` (one choke point
covers streaming + materialised + legacy), with an explicit
app-state key denylist (`push_state`, `app_lock_pin`,
`linked_devices` and sibling sync books) or, safer, an
allowlist; strip `push_endpoint`/`local_path` fields (or
null them — both are `Option` and restore already tolerates
`None`); decide TURN credential and peer endpoints as
documented policy, not accident. Mirror the filter on
import so old archives cannot reintroduce device-bound
state. Regenerate push registration + device id on restore.
