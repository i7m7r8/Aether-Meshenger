# Crypto deprecated-API audit — workspace grep (2026-12-19)

Scope: `~/workspace/aether-rust`, all crates. Grep only + the
three small fixes below; no solo push — integrator includes
these files in the next accumulated push and manual CI
(fmt/clippy `-D warnings`/test/android) is the verdict.
Compile was not run locally (parallel-agent build lock /
owner manual-CI rule).

## Fixed in this slice

1. **Non-strict Ed25519 verify (real gap)**
   `crates/aether-messaging/src/username_dht.rs` verified
   Everyone-mode username claims with plain
   `Verifier::verify`, while `aether-crypto/src/sig.rs`
   (audit M2) uses `verify_strict`. Plain verify accepts
   small-order endpoint keys / non-canonical scalars.
   Now `verify_strict`, `Verifier` import dropped.
   Existing `claim_round_trips_and_verifies` +
   `forged_or_mismatched_claim_rejected` cover the path.
2. **Stale rand comment** `crates/aether-push/src/fcm.rs`
   test key comment said "`rand` 0.9's `OsRng`"; workspace
   is rand 0.10 `SysRng` and aether-push has no rand dep.
   Comment corrected; embedded throwaway test key unchanged.
3. **Unused direct deps** `aether-crypto` declared
   `zeroize` + `subtle` but no source file names either
   (secret types zeroize via x25519-dalek/ml-kem/ml-dsa
   `zeroize` features). Both removed from
   `crates/aether-crypto/Cargo.toml`; `subtle` also removed
   from workspace `[workspace.dependencies]` (no other
   crate used it). `zeroize` workspace pin stays —
   aether-media uses it directly. Integrator: `cargo update`
   refreshes Cargo.lock (subtle remains transitive via
   dalek/rustls/rtc-crypto, which is upstream's choice).

## Grep results — clean

- `#[deprecated]`, `#[allow(deprecated)]`: **none** anywhere.
- Old rand: no `OsRng`, `thread_rng`, `gen_range/gen_bool`,
  `from_entropy`, `SmallRng/StdRng`. All randomness is
  rand 0.10 `SysRng` + `TryRng::try_fill_bytes`, or dalek /
  ml-kem / ml-dsa `generate()` / `random()` with the
  `getrandom` feature. `UnwrapErr(SysRng)` in sig.rs is the
  current rand_core 0.10 adapter, not a legacy shim.
- Pre-standard PQ: `pqcrypto-kyber/dilithium`, `kyber768`,
  `dilithium3` appear **only** in historical module-doc
  comments (kem.rs, sig.rs) explaining the C4 migration to
  RustCrypto `ml-kem 0.3` / `ml-dsa 0.1`. No such dep in any
  manifest or Cargo.lock.
- Weak/legacy primitives: no direct `md5`, `sha1`, `des`,
  `rc4`, `blowfish`, `twofish`, AES, `ring`, `openssl`,
  `sodium` use in source or manifests. (`sha1`/`md-5`/`ring`
  exist only transitively in Cargo.lock via rtc/webrtc/
  rustls/iroh stacks — upstream DTLS/TLS internals, never
  named by our code.)
- Current API shapes confirmed by grep: chacha20poly1305
  0.11 `KeyInit`/`Aead`/`Payload`/`Key::from`/`Nonce::try_from`
  (ChaCha + XChaCha in media vpn.rs), hkdf 0.13
  `Hkdf::<Sha256>::new/expand`, sha2 0.11 `Digest::digest`,
  blake3 1.8 `new_derive_key/new_keyed/keyed_hash/derive_key`,
  argon2 0.6 `Argon2::new(Argon2id, V0x13)/hash_password_into`
  (no PHC `PasswordHash/SaltString` path), keyring 4 /
  keyring-core 1 `Entry::new/new_in_store/get_password/
  set_password/delete_credential` (not deprecated
  `delete_password`), rsa 0.10 pkcs1v15 `Signer/Verifier`
  (FCM RS256 only), iroh 1.7 `SecretKey/EndpointId`
  (no `NodeId/NodeAddr`), mainline 8 / pkarr 9.
- Locked crypto versions (Cargo.lock): rand 0.10.5,
  rand_core 0.10.1, chacha20poly1305 0.11.0, hkdf 0.13.0,
  sha2 0.11.3, blake3 1.8.9, x25519/ed25519-dalek 3.0.0,
  ml-kem 0.3.8, ml-dsa 0.1.3, argon2 0.6.0, zeroize 1.9.2,
  keyring 4.2.0, rsa 0.10.0, iroh 1.7.0.
- Constant-time compares present where needed: blake3
  `Hash` equality for signalling MAC (auth_signaling.rs),
  hand-rolled fold compare for PIN verifiers
  (app_lock.rs, registration_lock.rs). No `signature ==`
  MAC compare in production paths (one test-only assert).

## Remaining, intentional / transitive (not fixable here)

- `setSpeakerphoneOn` (android.rs): deprecated Android API,
  used **only** below API 31; API 31+ uses
  `setCommunicationDevice`. Intentional compat fallback.
- jni 0.22: `Env::get_string` deprecated — already avoided
  (`JString::try_to_string`, push.rs comment); no call site.
- Transitive old `rand_core 0.6.4` / `getrandom 0.2.17` in
  Cargo.lock via crypto-common 0.1.7 (aead/cipher/digest
  0.10), nanorand/flume, ring — all upstream transitive,
  no direct dependency or API use. They leave when upstream
  (rtc/rustls/iroh) moves; nothing to bump locally.
- ML-DSA signing is `sign_deterministic` with FIPS 204
  context (sig.rs): hedged randomized variant needs a
  rand_core-0.10 RNG threaded through; deterministic is
  FIPS-valid, documented in code. Not deprecated.
- Wire/domain labels containing `v1` (ratchet/session/
  derive-key info strings) are protocol versioning, not
  backdated APIs; changing them is a wire break, not a
  deprecation fix.
