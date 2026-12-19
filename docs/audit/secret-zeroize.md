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
  Serde-serialised secret `String` fields are covered by the
  `SecretString` follow-up below.
- ~~Plaintext message bodies/drafts not zeroized~~ — **done** for
  records/wire/decrypt buffers (Drop-wipe + Debug redaction, see
  `plaintext-ram-zeroizing.md`); Slint UI models still hold
  displayed plaintext by necessity.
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

## Follow-up: serde secret strings (`SecretString`)

New `aether_crypto::SecretString`
(`crates/aether-crypto/src/secret_string.rs`): wraps
`Zeroizing<String>`, redacted `Debug`, no `Display`,
constant-time equality, and serde that serialises /
deserialises exactly like the inner `String` — wire and
store payloads written by plain-`String` builds parse
unchanged, and ours write identical bytes (unit-tested
against a legacy payload). `aether-media` and `aether-push`
gained a direct `aether-crypto` dependency to name it;
`Cargo.lock` needs the two new edges refreshed by the
integrator.

Converted fields (all previously plain `String` in
serde-carried structs; several also leaked through derived
`Debug` on the containing struct):

- messaging: `ChannelMeta.join_secret`,
  `ChannelFrame.join_secret` (`Option<SecretString>`),
  `EphemeralRoomInvite.token`,
  `EphemeralRoomRedeemFrame.token` (issuer token bytes also
  zeroized after hex encoding);
- store: `SettingsRecord.turn_credential` (derived `Debug`
  printed it);
- media: `TurnConfig.credential` (derived `Debug` printed
  it);
- push: `PushState.unifiedpush_token` / `fcm_token` /
  `unifiedpush_endpoint` (capability URL),
  `PushEndpoint::UnifiedPush.url` / `Fcm.token` (derived
  `Debug` printed both), `FcmToken.token`,
  `AccessToken.token`, `FcmServiceAccount.private_key`
  (manual `Drop` wipes replaced by the wrapper);
  `PushManager::registration_token` /
  `unifiedpush_registration` now return `SecretString`;
- app: `GroupCallFrame::MediaKey.secret_hex` (derived
  `Debug` on the frame enum printed the call secret),
  `PendingStreamingBackup.passphrase` (manual `Drop` wipe
  replaced), `PushEvent` connection tokens, channel
  join-secret plumbing (`new_join_secret` returns
  `SecretString`, CSPRNG bytes zeroized after hex encoding).

Deliberately not converted (not secret): public identity /
authorship key hex, signature hex, token *hashes*,
salt/verifier hex (hashes), ratchet-encrypted `key_hex`
ciphertext, message bodies/drafts/UI strings (user data,
see limits above).

Honest limits: serialising copies the secret into the
output buffer (caller's to wipe); deserialisers may copy
internally before the `String` we wrap; `Clone` still
makes real copies, each wiped on drop. Compile/test not
locally proven — `cargo test -p aether-crypto` sat 240 s
on parallel-agent package-cache/build-directory locks with
no compiler output; integrator runs integrated fmt/clippy
`-D warnings`/workspace test + manual CI. Push include:
`crates/aether-crypto/src/{secret_string.rs,lib.rs}`,
`crates/aether-{media,push}/Cargo.toml`, messaging
`channels_v2.rs` + `ephemeral_room.rs`, store
`records.rs`, media `webrtc.rs`, push
`{state,endpoint,sender,fcm}.rs`, p2p test constructions
(`discovery.rs`, `dht.rs`, `search.rs`), app
`{lib.rs,group_call_app.rs,channel_app.rs,push.rs}`, this
doc.
