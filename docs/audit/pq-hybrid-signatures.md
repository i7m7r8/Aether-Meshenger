# Post-quantum hybrid signatures audit (ML-DSA-65 + Ed25519)

Date: 2026-12-20. Scope: `crates/aether-crypto/src/sig.rs` and every
caller that signs/verifies with the identity hybrid key.

## Construction (verified in tree)

- Scheme: ML-DSA-65 (FIPS 204, NIST security category 3) via RustCrypto
  `ml-dsa` 0.1.3 + Ed25519 via `ed25519-dalek` 3.0.0, both FOSS.
  Wire: public key 32 + 1952 B, signature 64 + 3309 B.
- AND-combiner: verification requires **both** halves; there is no
  fallback path that accepts a classical-only or PQ-only signature
  anywhere the hybrid key is used (Noise/session handshake, prekey
  bundles + AEPI02 trailer, call/group-leg signalling, roster
  invite/signal/authorship announcements, SOS alert/cancel/ack/
  location, linked-device list, key rotation, channel metadata).
- Domain separation: ML-DSA signs with FIPS 204 context
  `aether hybrid signature v2`; Ed25519 signs the same tag + NUL +
  message and is checked with `verify_strict` (small-order /
  non-canonical rejection). Each protocol additionally prefixes its
  own domain in the signed bytes (prekey bundle, SOS, roster, key
  rotation, linked devices, channel v3, AEPI02 trailer), so a
  signature cannot be transplanted across protocols.
- Signing: ML-DSA hedged randomized variant (`sign_randomized`,
  OS randomness) — fault/repeated-message nonce reuse is not
  deterministic. Ed25519 deterministic per RFC 8032.
- Key generation: OS RNG both halves (`SysRng` / crate generate).
  Stored secret is seed-form only (Ed25519 32 B + ML-DSA seed 32 B),
  `Zeroizing` on export, redacted `Debug`, `zeroize` features on.
  Pre-standard expanded Dilithium encodings are rejected, not
  silently migrated.
- Verify order is Ed25519 first (cheap) then ML-DSA, so garbage
  frames cannot force the expensive PQ verify first; callers add
  MAC/replay/rate gates before hybrid verify on hot paths.
- `PublicIdentity` deserialisation validates exact key lengths, so
  fingerprint concatenation is unambiguous.

## Honest limits / classical-only surfaces (not hybrid)

These are deliberate, documented in code, and are the remaining
quantum-relevant gaps — none of them can forge a hybrid identity
signature, but a future CRQC could forge these layers:

1. SFrame per-frame authorship is Ed25519-only (a 3309 B ML-DSA
   signature cannot ride a media packet). The authorship *key* is
   distributed hybrid-signed, and stream confidentiality is
   symmetric; only per-frame authorship is classical-strength.
2. Username DHT claim is signed by the endpoint Ed25519 key
   (BEP44 slot constraints); it carries the identity fingerprint
   and must stay unverified until safety-number check.
3. DHT rendezvous / BEP44 records and the iroh endpoint id are
   Ed25519 (protocol-inherent); strict re-verification is applied
   (`strict_verify.rs`), and endpoint ids are never treated as
   identity proof — the hybrid identity key is.
4. ML-DSA-65 is category 3, matching ML-KEM-768. ML-DSA-87
   (category 5, pk 2592 B / sig 4627 B) would be a wire-breaking
   identity-format change for every stored identity, QR/invite and
   DHT record; it should only land as a versioned identity v3 with
   dual-verify migration, not a silent swap.

## Residual notes

- `HybridSigningKeypair::sign` panics only if OS randomness fails
  inside hedged ML-DSA signing; no caller-controlled input can
  trigger it (fixed context string).
- `HybridVerifyingKey` fields are public, so length validation
  lives in `from_bytes`/`verify`; `verify` re-checks both lengths
  and rejects malformed encodings before use.
