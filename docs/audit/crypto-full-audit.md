# aether-crypto full audit (2026-12-19)

Scope: all 11 source files (4,846 lines). Build-blocker fixes only;
other findings recorded, not changed, per owner feature-pause order.

## Fixed
- `identity.rs read_field`: `offset + len` could overflow/wrap on
  32-bit targets with a crafted u32 field length, panicking instead
  of returning `InvalidInput`. Now `checked_add`.
- `padding.rs unpad`: same overflow class on `LEN_PREFIX + real_len`
  with a crafted length prefix. Now `checked_add` + `is_none_or`.

## Verified sound
- Hybrid KEM combiner domain-separated, length-prefixed, bound to
  ML-KEM public key + full ciphertext; low-order X25519 rejected in
  encapsulate/decapsulate/static_dh; ML-KEM key modulus-validated.
- Hybrid signatures: both halves required, domain-separated,
  Ed25519 `verify_strict`, fixed wire lengths enforced.
- Ratchet: trial-copy verify-before-mutate, reflection reject,
  direction-separated header keys, skipped-key bound 65,536 with
  eviction, replay rejected, Drop zeroizes all live keys.
- Safety number symmetric, domain-separated, length-prefixed.
- Secret Debug redacted everywhere; SecretString constant-time eq.
- Persist: Argon2id 19 MiB/t2/p1, AEAD AAD-bound, 0600 on Unix.

## Findings (not changed: not build blockers)
1. Ratchet/noise DH outputs are not checked for contributory
   (low-order) points: `ratchet.rs` new_with_role/rotate/
   step_receiving_chain, `noise.rs` es/ss/ee/se. KEM secret still
   protects session establishment, and headers are AEAD-authenticated,
   but a peer-supplied low-order ratchet DH key would make the
   rotated root predictable to anyone holding the old root,
   weakening post-compromise security. Add `was_contributory`
   checks (API change: rotate/new_* are infallible today).
2. `kem.rs mlkem_secret_bytes` uses `unwrap_or_default`: if a
   future ml-kem keygen path ever yields `to_seed() == None`, the
   stored seed silently becomes all-zero and the identity changes
   on restore. Make it fallible or expect with justification.
3. `noise.rs initiator_start`/`responder_respond` zero-secret
   wrappers are public footguns; session path does not use them.
4. Noise transcript is not a full Noise `h` chain (ciphertexts not
   mixed); session signatures cover the messages, raw IK API is
   weaker. Replay of msg1 is accepted by responder (caller must
   dedupe / not commit state until msg2 ack).
5. `persist.rs`: non-atomic write, permissions set after write,
   create race between processes, keychain/derived key held as
   plain `[u8; 32]` in places (not Zeroizing), keychain-decrypt
   success + identity-parse failure does not fall back to passphrase.
6. `PublicIdentity`/`HybridKemPublicKey`/`HybridVerifyingKey`
   public fields allow constructing unvalidated values (serde
   included); fingerprint can be computed over arbitrary lengths.
7. AEAD random 96-bit nonces: fine for ratchet message keys
   (unique per message) and header keys (rekey at 100), but direct
   long-lived-key callers must bound message count per key.
8. ML-DSA deterministic signing (fault-attack surface); hedged
   variant needs rand_core 0.10 RNG wiring.
9. `padding::pad` truncates length prefix above u32::MAX payload
   (unpad then rejects; >4 GiB plaintext only).
10. Ratchet `encrypt` advances chain before header/body encryption;
    an RNG failure consumes a message number (peer skips it safely).

## Compile proof
Local `cargo clippy/check -p aether-crypto` could not complete:
parallel build agents held the build-directory lock (90s+ wait,
twice). Touched files rustfmt edition-2024 clean. CI is the verdict.
Prior CI176: aether-crypto checked clean in clippy job raw log.

## Re-audit 2026-12-20 (blocker fixes)

Fixed from the findings list above:
1. Contributory DH everywhere: ratchet constructors are now
   fallible (`new_initiator`/`new_responder -> Result`) and
   reject low-order remote keys; `step_receiving_chain`
   rejects a low-order header DH key before mutating state
   (trial copy discarded); `rotate` aborts keeping the current
   chain if the remote key is non-contributory. Noise IK
   checks es/ss/ee/se on both sides.
2. `mlkem_secret_bytes`: seed stored explicitly in the keypair
   at generate/restore; no `unwrap_or_default` silent zero seed.
3. Zero-secret `initiator_start`/`responder_respond` wrappers
   removed (only tests used them; they now pass an explicit
   zero secret to the `*_with_kem` forms). Session path unchanged.
5. Persist: atomic no-clobber write (temp file `0600` before
   bytes, fsync, hard-link into place, directory fsync);
   create-race loser loads the winner's identity; keychain and
   passphrase keys are `Zeroizing` end to end; keychain
   decrypt-ok/parse-fail falls back to passphrase.
6. `PublicIdentity` manual `Deserialize` validates both key
   shapes (serde wire format unchanged), so peer-supplied
   bundles cannot construct arbitrary-length identities.
8. ML-DSA hedged randomized signing (`rand_core` feature,
   OS randomness) instead of deterministic.
9. `padding::pad` is fallible: payload over `u32::MAX` errors
   instead of truncating the length prefix. Callers updated
   (ratchet encrypt, messaging media).
10. Ratchet `encrypt` commits chain step + message number
    only after header and body encryption succeed; overflow
    checked before encrypting.

Also: AEAD random-nonce per-key message bound documented;
`identity.rs read_field` offset arithmetic fully checked.
Pre-existing test failures found and fixed: padding bucket
neighbour assertion (1000/1100 are different buckets),
padding tampered-length case (250 fits the same bucket with
zero tail and is indistinguishable from an honest payload;
253 crosses buckets), identity Debug length bound (202 chars).

Remaining, not blockers: Noise transcript is not a full `h`
chain and msg1 replay dedupe is the caller's job (session
signatures + handshake hash bind the full handshake;
messaging keeps a replay cache); public fields on
`HybridKemPublicKey`/`HybridVerifyingKey`/`HybridSignature`
can still hold unvalidated lengths, but every parse/verify/
encapsulate path validates before use; keychain create race
between two processes can still interleave key storage (the
identity file itself no longer clobbers).
