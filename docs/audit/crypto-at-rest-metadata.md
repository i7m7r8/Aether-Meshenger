# Crypto slice 3 — at-rest / metadata audit (2026-12-21)

Scope: store encryption, Android key storage, mailbox sealing,
push payload, logs/diagnostics, backup encryption. No DHT/UI
files touched.

## Verified already-strong (no change)

- **Store**: redb values AEAD (ChaCha20-Poly1305, random nonce,
  AAD = table:key); passphrase mode Argon2id 64 MiB/t=3 with
  per-DB salt + canary binding mode/salt/params; word/trigram/
  typo indexes keyed-hash (not dictionary-reversible); app-state
  blobs encrypted in-store, legacy plaintext JSON migrated+deleted.
- **Android key storage**: store key in Android Keystore via
  keyring-core/android-native-keyring-store; raw `store-key.bin`
  deleted once keychain holds the key, only remains as 0600
  fallback when no keychain; `allowBackup=false`,
  `usesCleartextTraffic=false`; identity file AEAD under a
  store-key-derived key; passphrase wrap file for locked mode.
- **Mailbox sealing**: per-slot/per-message/per-segment keys
  BLAKE3-derived from the session handshake hash with
  directional sender/recipient + epoch/slot/message binding in
  both key and AAD; manifest padded fixed-size.
- **Push payload**: no message content ever. GMS payload is
  RFC 8291 aes128gcm-encrypted; UnifiedPush/embedded payload is
  only `aether-wake-v1:<sender endpoint id hex>` (+call kind) —
  the distributor sees sender endpoint id + timing, never body.
  Honest limit: encrypting the UnifiedPush ping needs a
  recipient wake key in endpoint exchange (not built).
- **Logs/diagnostics**: call/group diagnostics scrub peer id and
  IPv4; Java Log lines carry no ids/bodies; Rust tracing logs
  peer ids (metadata, local logcat only) but no secrets, bodies,
  endpoints or tokens found by grep audit.

## Fixed this slice

1. **Backup/chat-export KDF was OWASP-minimum** (Argon2id
   19 MiB, t=2 via `derive_store_key`) while the store itself
   uses 64 MiB, t=3. Files that leave the device are the
   offline brute-force target, so new containers use the
   strong profile: backup `AETHER-BACKUP-V5`, chat export
   `AETHER-CHAT-EXPORT-ENC-V2`, both via new
   `aether_crypto::derive_passphrase_key`. V4/V1 files remain
   readable through the legacy derivation; AAD binds the
   actual magic, so relabelling fails AEAD.
2. **Mailbox derived keys were plain `[u8; 32]`** and the
   key-material buffer (containing the session secret) was a
   plain `Vec` — neither zeroized. `derive`/`key_material`
   and all seven slot/payload/segment key helpers now return
   `Zeroizing<…>`.

## Honest limits / not done

- Key-wrap file (`key-wrap.bin`) and legacy salt-file path still
  derive with the minimum profile (format has no version
  marker; needs a versioned wrap format + migration).
- Media files on disk are plaintext inside the app-private
  directory (Signal-equivalent); protection is Android
  sandbox + file-based encryption, not per-file AEAD.
- UnifiedPush wake ping sender-id metadata (above).
- Device proof owed: restore a v4 backup and a v5 backup,
  decrypt a v1 and a v2 chat export, wrong-passphrase failure
  on each.
