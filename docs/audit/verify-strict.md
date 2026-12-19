# verify_strict audit — all signature verify sites (2026-12-19)

Sweep of every signature verification reachable from the app,
including verification done inside dependencies whose result we
trust. Plain Ed25519 `Verifier::verify` is cofactored and accepts
small-order public keys / `R` components and other malleable
encodings; `verify_strict` rejects them. Every site below must be
strict, or re-verified strictly in our layer.

## Already strict (our code)

| Site | Path |
|---|---|
| Hybrid identity signatures (Ed25519 half) | `aether-crypto/src/sig.rs` `HybridSigningKeypair::verify` → `verify_strict`; ML-DSA half `verify_with_context` (FIPS 204), both halves required |
| Noise handshake identity proof | `aether-crypto/src/noise.rs` → hybrid verify above |
| Prekey bundle | `aether-messaging/src/prekeys.rs` → hybrid verify |
| Store-forward sender seal + carrier custody receipt | `aether-messaging/src/store_forward.rs` → hybrid verify |
| Linked-device list | `aether-messaging/src/linked_devices.rs` → hybrid verify |
| Username claim (endpoint Ed25519) | `aether-messaging/src/username_dht.rs` → `verify_strict` directly |
| iroh endpoint identity (QUIC/TLS) | `iroh-base` 1.7.0 `PublicKey::verify` → `verify_strict` upstream |

Call-signalling detached signatures (`aether-media`
`SignalingVerifier` trait) have no production implementation
wired in the app yet; the trait contract already requires both
hybrid halves + strict verification. Whoever wires it must route
through `HybridSigningKeypair::verify`.

## Was plain `verify` upstream — now re-verified strictly

| Site | Upstream check | Fix |
|---|---|---|
| BEP 44 records (prekey advertisement, username slot) via `RendezvousDht::lookup_record` | `mainline` 8.0.1 `MutableItem::from_dht_message`: plain `key.verify(...)` | `crates/aether-p2p/src/strict_verify.rs::verify_bep44_record_strict` — key + salt pinned to the request, `verify_strict` over the BEP 44 signable; failure drops the record (`NotFound`) |
| pkarr address records via `DhtDiscovery::resolve_info` | `pkarr` 9.0.0 and `iroh-dns` 1.7.0 `SignedPacket::from_bytes`: plain `public_key.verify(...)` | `verify_pkarr_packet_strict` — packet key pinned to the resolved endpoint id, `verify_strict` over the pkarr signable before any address is trusted; failure is `Invalid` |

Honest severity: with the key already pinned by the caller this
was chiefly malleability / small-order-key / cross-implementation
inconsistency (one client believing a DHT record another
rejects), not a straight forgery against an honest pinned key.
It is fixed anyway: inconsistent acceptance is how poisoned DHT
records get believed.

## Not Ed25519 signature verification

- FCM RS256 (`aether-push/src/fcm.rs`): we only *sign* JWTs;
  the `rsa` `verify` call is a unit test of our own signature.
- Delta-update APK check (`aether-push/src/update.rs`
  `verify_apk`): SHA-256 + signing-cert fingerprint pin; the
  Android installer remains the authority that verifies the APK
  signature itself (stated in that module's docs).
- MACs/AEAD (ratchet, sealed sender, signalling tag, store
  header): symmetric authentication, no Ed25519 verify site.

## Tests

`strict_verify` unit tests: genuine BEP 44 + pkarr records
accept; tampered value/seq/salt/DNS tail, substituted key, wrong
expected key, truncated packet, small-order public key and
small-order `R` all reject.
