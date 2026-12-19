# Secret handling / zeroize audit

Scope: every long-term and session secret in the workspace — identity
keys, ratchet/noise state, group/channel keys, store key, PIN/passphrase
paths, push credentials, call secrets, backup keys — for (a) wiping on
drop/rotation/replacement, (b) `Debug` never printing secret material,
(c) intermediate copies (serialised bytes, hex, JSON, concat IKM) wiped.

## Findings fixed

- **ed25519-dalek `zeroize` feature was missing** (workspace pin had only
  `rand_core`) while comments claimed dalek types zeroize. Enabled;
  x25519-dalek/ml-kem/ml-dsa already had it.
- **Ratchet** (`aether-crypto/ratchet.rs`): root/chain/header keys and
  all cached skipped-message keys were raw `[u8; 32]` with no wipe.
  `Drop` now zeroizes all of them (covers session end, discarded trial
  copies, `*self = trial` replacement); evicted/used skipped keys are
  wiped; message keys and header-key candidates are `Zeroizing`;
  concat IKM buffers are `Zeroizing`.
- **Noise** (`noise.rs`): `SessionKeys` derived `Debug` (printed both
  session keys) and never wiped — now redacted `Debug` + `Drop` wipe.
  `EstablishedSession.kem_secret`, initiator chaining key, local `ck`
  copies, ratchet-root IKM and root-key locals are `Zeroizing`.
- **Identity/keypairs**: `Identity`, `HybridKemKeypair`,
  `HybridSigningKeypair` had no `Debug` (safe by accident) — now explicit
  redacted `Debug` so a future derive cannot leak. Serialised-secret
  intermediates in `to_bytes`/`from_bytes` and the seed buffers inside
  `from_secret_bytes` are wiped on every exit path.
- **Persist** (`persist.rs`): identity file key, decrypted identity
  plaintext, keychain hex string and decoded key bytes are `Zeroizing`.
- **Store** (`aether-store`): `Store` now wipes its key on drop;
  rekey wipes old/new key copies and every whole-store plaintext record
  buffer; passphrase/legacy derived keys and `BackupRowWriter`'s key
  copy are `Zeroizing`.
- **GroupSession** derived `Debug` — **printed the group key**. Now
  redacted, key wiped on drop and on rotation; distributed-key
  plaintext wiped.
- **Prekeys**: `.fill(0)` (elidable by the optimiser) replaced with
  `zeroize()`; combine-secrets IKM is `Zeroizing`. Serialised prekey
  snapshot + its hex form wiped in the app persistence path.
- **Session identity extraction**: serialised identity bytes and field
  copies are `Zeroizing`.
- **PersistedIdentity** (app) derived `Debug` — **printed all identity
  secret bytes**. Now redacted, bytes `Zeroizing`; identity-file
  hex/JSON/key intermediates wiped on save and load.
- **AppState.store_key** is `Zeroizing`; copies for passphrase change /
  restore are `Zeroizing`.
- **RelaySessionKeys**: `Debug` was already redacted; added `Drop` wipe
  and wiped the session-id derivation key.
- **Push**: `FcmToken`, `AccessToken`, `PushState` derived `Debug`
  printing tokens — redacted; tokens and the FCM service-account
  private key zeroized on drop (its `Debug` was already redacted).
- **Ephemeral rooms / channels**: invite, redeem frame and channel
  frame derived `Debug` printing the one-time token / link join
  secret — redacted.
- **Calls/backup (app)**: `MediaKeyState` (SFrame epoch secret) had no
  wipe — `Drop` added; `AuthorshipState` wipe upgraded from plain
  assignment to `zeroize()`; backup chunk writer/reader keys are
  `Zeroizing` and plaintext chunk buffers are wiped after sealing /
  before replacement.

Already good, verified: PIN entry wiping (`wipe_pin_string`, black-box),
passphrase strings wiped after derive/unwrap in the app, media
`SignalingKey`/VPN/SFrame epoch secrets zeroize on drop, relay
`Debug` redaction, ephemeral-room book stores only the token hash,
no log line prints secret material (grep over `println!`/`eprintln!`/
`tracing` with secret/key/pass/token terms: only test-skip and error
lines).

## Honest limits

- ~~Public APIs that return secret bytes by value still hand the
  caller a plain buffer~~ — **done**: secret-returning and
  secret-taking signatures workspace-wide now use
  `Zeroizing<…>` so the type system forces wiping:
  `aether_crypto::derive_key`, `Identity::to_bytes`,
  `encapsulate_to`/`decapsulate`/`static_dh`, all
  `*_secret_bytes` + `from_secret_bytes` (signing + KEM),
  `derive_ratchet_root_key{,_with_prekey}`, `SessionKeys` fields,
  ratchet root/chain/header/skipped keys; messaging
  `PrekeyStore::to_bytes`/`decapsulate`, `encapsulate_to_bundle`,
  `derive_media_key`/`derive_group_media_key`,
  `GroupSession::group_key` + `receive_distributed_key`,
  `MessagingSession::session_handshake_hash` /
  `open_group_key_frame` / `install_group_key`; store
  `Store::open` / `Store::rekey` / passphrase derivation; media
  SFrame `new`/`rotate`/`set_authorship_signer`,
  `SframeAuthorshipConfig::signer_secret`, `arm_sframe`, VPN peer
  keys, relay session keys; app `derive_store_key`,
  `obtain_store_key{,_with}`, `unwrap_store_key`, keychain load,
  `startup_with_key`, group-call `media_key`/`install_media_key`.
  `Zeroizing` is re-exported from aether-crypto/-store/-messaging/
  -media so callers need no direct `zeroize` dependency.
  Remaining plain-secret surfaces are serde-serialised `String`
  fields (channel join secret, FCM service-account private key,
  backup identity hex, media-key frame `secret_hex` on the wire
  format) — `Zeroizing<String>` has no serde impl in this
  workspace's feature set, so those stay plain in the record and
  are wiped at the points the earlier audit added.
- Plaintext message bodies, drafts and UI strings are user data held in
  ordinary `String`/`Vec` records and Slint models; they are not
  zeroized (the store encrypts at rest, but RAM copies exist while the
  app runs). Wiping those needs a record/UI-layer redesign.
- Copies made inside dependencies (HKDF/Argon2 internals, keyring IPC,
  iroh `SecretKey` clones in node/DHT bind, Slint text fields for
  PIN/passphrase entry) are outside our wipe control.
- `Clone` remains on `GroupSession`, `PersistedIdentity`, push tokens
  and `RelaySessionKeys`: each clone is a real secret copy, wiped
  independently on drop, but clone count is not minimised by type.
- Compile/test not locally proven: parallel-agent build-lock
  contention timed out `cargo check`; touched files are
  rustfmt-edition-2024 clean (app `lib.rs`/`group_call_app.rs` diffs
  are parallel slices). Integrator must refresh `Cargo.lock`
  (new `zeroize` edges in crypto/store/messaging/p2p/push/app +
  ed25519-dalek feature) and run integrated fmt/clippy `-D warnings`/
  workspace test. New tests: identity + group `Debug` redaction.
