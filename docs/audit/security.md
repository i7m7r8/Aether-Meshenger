# Aether-Meshenger (pure Rust) — Security Audit

Date: 2026-12-19. Base: `~/workspace/aether-rust` (crates were `yzchat-*` at audit
start, renamed to `aether-*` by a sibling agent mid-audit; paths below use the
new names, content unchanged). Scope: `aether-crypto`, `aether-store` in depth;
envelope/session/group/transfer (`aether-messaging`), DHT/discovery/protocol
(`aether-p2p`), QR/invite, Android secret storage, update verification
(`aether-app`, manifest). No shared-tree files were edited. Patches below are
ready to apply but **not applied**; several are wire-breaking and must land
together with a version bump (see §P0 order).

Verdict: **not production-grade yet.** The PQ handshake idea is sound, but
there are unauthenticated plaintext paths that bypass it entirely (file
transfer = arbitrary file write), verification that cannot ever match
(safety numbers), and a ratchet that destroys its own state on a reflected
or corrupted message. Fix C1–C5 before any public release.

---

## CRITICAL

### C1. Unauthenticated file transfer → arbitrary file overwrite (path traversal)
`aether-app/src/lib.rs:7608-7634` (`handle_incoming_frame`),
`7984-8150` (`handle_chunk_frame`, `try_finalize_transfer`)

`Chunk` and `FileHeader` are plain JSON frames tried **before** handshake/
ratchet routing. Any peer that can dial the endpoint (endpoint id is public
via DHT/mDNS/invite; only a blocklist check applies — no contact, no session,
no signature) can send header+chunks. The BLAKE3 check compares against the
*sender-supplied* hash, so it authenticates nothing. Finalize does:

```rust
let local_path = downloads.join(&header.file_name); // file_name is attacker text
std::fs::write(&local_path, &bytes)?;
```

`file_name = "../identity.bin"`, `"../store-key.bin"`, `"../peer-identities.json"`,
or an absolute path escapes `downloads/` → overwrite identity/store key/settings
with attacker bytes (DoS at minimum; overwrite `peer-identities.json` /
`peer-fingerprints.json` = trust-anchor poisoning, see H4). Same unauthenticated
pattern: call signalling (`7469`, any peer can ring/hangup/inject ICE),
identity exchange (H4). Group-key/group-message frames at least require a
ratchet/group key.

Patch (all three parts required):
```rust
// 1. Route Chunk/FileHeader/CallSignaling only for peers with an established
//    ratchet session AND an accepted contact; ideally carry them inside the
//    ratchet envelope (CustomFrame) like live-location already does.
// 2. Sanitise the name regardless (defence in depth):
fn safe_download_path(dir:&Path, name:&str)->Option<PathBuf>{
    let base = Path::new(name).file_name()?;              // strips ../ and /
    if base.is_empty() || base.to_string_lossy().starts_with('.') { return None; }
    let p = dir.join(base);
    if p.parent() != Some(dir) { return None; } Some(p)
}
//    + write with OpenOptions create_new(true), never truncate existing files;
//    + verify size_bytes == bytes.len() and total_chunks == ceil(size/64KiB).
// 3. Bind header+chunks to sender: header inside ratchet envelope, chunks
//    AEAD-sealed per chunk (media.rs encrypt_media_frame exists) with
//    AAD = transfer_id||index||total||sender.
```

### C2. Safety numbers can never match between the two peers
`aether-crypto/src/hash.rs:24-44`, `identity.rs:113`, `aether-p2p/src/identity.rs:57-95`

`safety_number(local, remote) = BLAKE3(local||remote)` is order-dependent and
every caller passes *local first* ("The order of the arguments matters: pass
the local fingerprint first"). Alice computes H(A‖B), Bob computes H(B‖A) —
different numbers, always. Out-of-band verification is therefore broken by
construction; users will learn to ignore mismatches, which defeats the only
MITM defence for TOFU identities (H4). Also: 6-byte chunks mod 10^12 is biased
and wastes entropy; no domain separation; fingerprint inputs are hex strings.

Patch (Signal-style, symmetric; **changes displayed numbers — announce it**):
```rust
pub fn safety_number(a:&str,b:&str)->String{
    let (lo,hi)=if a<=b{(a,b)}else{(b,a)};
    let mut h=blake3::Hasher::new_derive_key("aether safety number v2");
    h.update(lo.as_bytes()); h.update(hi.as_bytes());
    // iterate hash 5200x like Signal if short fingerprints ever shrink;
    // render 12x5 digits from disjoint 5-byte chunks mod 100000.
    ...
}
// test: assert_eq!(safety_number(a,b), safety_number(b,a));
```

### C3. Double Ratchet: state mutated before authentication; reflection kills session
`aether-crypto/src/ratchet.rs:576-600` (`decrypt`), `165` (`#[derive(Clone)]`)

`decrypt()` finalises the old chain, steps the DH ratchet
(`step_receiving_chain`), and advances/caches skipped keys **before**
`decrypt(&message_key, &message.ciphertext, …)` verifies the body. A single
corrupted/tampered body permanently desynchronises the session (root key
rotated, counters advanced, skipped keys consumed). Worse, header keys are
identical in both directions (H1), so **reflecting Alice's own message back
to Alice** decrypts its header, `dh_public` ≠ remote/previous ⇒ treated as a
new DH rotation ⇒ her receiving chain is destroyed by an unauthenticated
network attacker who merely replays one captured frame. Signal's spec
requires decrypt-on-a-copy, commit-on-success.

Patch:
```rust
pub fn decrypt(&mut self,msg:&RatchetMessage,aad:&[u8])->Result<Vec<u8>>{
    let mut trial = self.clone();            // cheap vs. session loss
    let pt = trial.decrypt_inner(msg,aad)?;  // current body of decrypt()
    *self = trial; Ok(pt)
}
// + reject header.dh_public == self.dh_public (reflection) explicitly;
// + direction-separated header keys (H1) make reflection fail AEAD anyway.
```
Note `Clone` on secret state is itself a finding (M4) — keep the clone
internal, remove/privatise the public derive if possible.

### C4. Pre-standard Kyber/Dilithium presented as FIPS ML-KEM/ML-DSA; unmaintained, known verifier bug
`Cargo.toml:37-39`, `aether-crypto/src/kem.rs`, `sig.rs`, `lib.rs:4-8`

`pqcrypto-kyber 0.8.1` (`kyber768`) and `pqcrypto-dilithium 0.5.0`
(`dilithium3`) are **pre-standard** Kyber/Dilithium, not FIPS 203 ML-KEM-768 /
FIPS 204 ML-DSA-65 (different domain separation/padding; not wire-compatible
with real ML-KEM/ML-DSA despite identical sizes). Both crates are unmaintained
(RUSTSEC-2024-0381 / RUSTSEC-2024-0380). `pqcrypto-dilithium` 0.5.0 has
RUSTSEC-2026-0593: with the default `avx2` feature on x86_64, verification
accepts non-conforming signatures (z-norm unchecked) that its own portable
verifier rejects, and rejects some valid ones; no patched version expected.
The successor `pqcrypto-mlkem/mldsa` line is also unmaintained with
RUSTSEC-2026-0585 (no FIPS 203 input checks), RUSTSEC-2026-0586 (same AVX2
verifier bug) and RUSTSEC-2026-0657 (uninitialised heap memory in `sign_ctx`
for ctx > 255 B) — this is exactly what forced yzchat main's migration on
2026-12-17 to RustCrypto `ml-kem 0.3.8` + `ml-dsa 0.1.3` (zero `pqcrypto-*`
left, cargo-audit green). This tree still ships the older, worse pair, and
there is no `cargo audit`/`cargo deny` job in `.github/workflows/ci.yml`.

Patch: mirror the yzchat-main migration (same sizes; wire format changes
because pre-standard ≠ FIPS — bump identity/handshake version, regenerate
identities, fail closed on old bytes):
```toml
# workspace Cargo.toml: delete pqcrypto-kyber/dilithium/traits
ml-kem = "0.3"   # MlKem768, EncapsulationKey::from_bytes + modulus check
ml-dsa = "0.1"   # MlDsa65, sign with FIPS 204 context = domain tag (<=255 B)
```
Stored secrets become seed form (ML-KEM 64 B, ML-DSA 32 B) as in yzchat main;
add ACVP/Wycheproof vectors + `cargo audit` + `cargo deny check` to CI.
Interim mitigation only (not a fix): `default-features=false` to drop `avx2`.

### C5. Store passphrase path is a fast unsalted KDF; app fallback leaves raw key beside the DB
`aether-store/src/store.rs:166-175`, `aether-app/src/lib.rs:694-745, 388, 1039-1051, 2120-2150`

a) `Store::open_with_passphrase` derives the DB key with **HKDF-SHA256, fixed
salt `b"aether store"`** — identical key for every user with the same
passphrase, brute-forceable at hash speed. (App path uses Argon2id correctly;
this public API is a trap — delete it or make it Argon2id+random salt.)
b) Android/desktop fallback: when the keychain/Keystore is unavailable the
**raw 32-byte store key is written to `store-key.bin` in the same directory**
as the encrypted DB and `identity.bin`; after migration into the keychain the
file is deliberately left behind ("only removed by an explicit set-passphrase").
Anyone with a file extraction/backup of the data dir has key + ciphertext.
`allowBackup=false` and 0600 help, but at-rest encryption is then theatre.
c) Plaintext side files in the same dir: `known-peers.json` (peer ids +
addresses), `peer-identities.json`, `peer-fingerprints.json` (trust anchors,
unauthenticated — local tamper = MITM), `app-settings.json` (relay URL, DHT/
STUN toggles). None are encrypted or MACed.

Patch: delete `store-key.bin` immediately after successful keychain migration
(and on every launch if keychain load succeeds); if no Keystore and no
passphrase, require a passphrase instead of writing a raw key (or wrap the
fallback key with a Keystore key / Argon2id passphrase); move peer
identities/fingerprints/known-peers/settings into the encrypted store;
`open_with_passphrase` → Argon2id(19 MiB,t=2 minimum; prefer 64 MiB,t=3)
with per-DB random salt stored in a header (see H5).

---

## HIGH

### H1. Ratchet header keys: shared both directions, reused across rotations
`ratchet.rs:150-153, 200-215, 290-330`
`header_key(root)` is the same for sending and receiving, and `rotate()` sets
the new sending header key to `header_key(old_root)` — i.e. **unchanged** on
first rotation. One ChaCha20-Poly1305 key encrypts headers in both directions
across multiple chains with random 96-bit nonces (birthday bound, known-
plaintext structure), and enables the C3 reflection. Patch: derive per-chain,
per-direction header keys from the *new* root with distinct info strings
(`…header send v2` / `…header recv v2`, initiator/responder), keep
`next_header_key` like Signal; or switch AEAD to XChaCha20-Poly1305 (192-bit
nonce) everywhere a key encrypts many messages (also store, H5).

### H2. No contributory-DH checks anywhere; X25519 key reuse across protocols
`kem.rs:170-215`, `noise.rs` (es/ss/ee/se), `ratchet.rs` (all DH)
No `was_contributory()` check: a low-order peer/ephemeral public key forces
an all-zero DH output (known shared secret component). The long-term KEM
X25519 secret is simultaneously the Noise IK static secret; endpoint secret
is derived from the store key (`lib.rs` header) so store-key compromise =
endpoint + identity + DB. Patch: reject non-contributory DH in one helper
used everywhere; separate static Noise key from KEM key (sign the binding);
derive endpoint/identity/store keys via HKDF with distinct info from a
master key that itself never encrypts data.
```rust
fn dh(s:&StaticSecret,p:&PublicKey)->Result<[u8;32]>{
  let ss=s.diffie_hellman(p);
  if !ss.was_contributory(){return Err(CryptoError::VerificationFailed("low-order DH".into()))}
  Ok(*ss.as_bytes()) }
```

### H3. Handshake: replayable, no recipient binding, expensive verify before cheap checks, downgrade APIs
`noise.rs:140-175, 745-830`, `session.rs:415-470` (`accept_session`)
- Msg1 signature covers `prologue‖kem_ct‖e‖enc_static` — no domain tag, no
  length prefixes, **no responder identity/fingerprint, no timestamp/nonce**.
  A captured msg1 can be replayed forever; `accept_session` installs the new
  ratchet immediately, replacing a live session (session-teardown DoS), and
  each replay forces ML-DSA verify + ML-DSA sign + KEM decap (CPU DoS;
  ~4.6 KB in, signature out). No replay cache, no rate limit, no
  contact-request gate in the session layer.
- `initiator_start`/`responder_respond` are public wrappers with a **zero
  hybrid secret** — a silent PQ-downgrade footgun. Delete them.
- Not actually Noise: no transcript hash `h`, ciphertexts/statics not mixed
  into `ck`, AAD is only `prologue‖e`. Don't claim Noise IK; either adopt
  `snow` with a PSK = hybrid secret, or rename + document as custom.
- `EstablishedSession` retains and exposes `kem_secret()` indefinitely;
  `SessionKeys: Clone+Debug+PartialEq` prints keys in logs. Zeroize/drop.
Patch: sign `b"aether hs1 v2"‖len-prefixed(prologue, initiator_fp,
responder_fp, kem_ct, noise_msg1, timestamp)`; reject |now−ts|>5 min;
cache seen msg1 hashes (bounded, e.g. 4096, TTL 10 min); don't replace an
existing ratchet until first ratchet message decrypts (keep old+pending);
rate-limit handshakes per peer/IP; verify Ed25519 (cheap) — already first —
but add a cheap PoW/cookie or contact gate before ML-DSA verify for
unknown peers.

### H4. Identity trust: unauthenticated TOFU exchange, silent key change, mDNS overwrites QR trust anchor
`aether-app/src/lib.rs:1984-2010, 2310-2360, 2156-2175, 3315-3345`
Public identities arrive as plaintext JSON, bound to the endpoint only by
transport. With no expected fingerprint it's pure TOFU; `note_peer_identity`
**overwrites** a stored identity with a different one silently (no warning,
`verified` not reset, safety number only filled if `None` — the old number
stays displayed for the new key). `record_expected_fingerprint` overwrites
unconditionally, and `merge_lan_peer` calls it from **unauthenticated mDNS
TXT records** — a LAN attacker advertising a victim endpoint id + attacker
fingerprint replaces the QR-established expectation (DoS today; MITM if the
user then re-adds via LAN). Invite/QR itself is unsigned: endpoint id,
addresses and fingerprint are not cryptographically bound, no expiry, and
arbitrary `ip:port` + `push=` URL in a scanned QR are dialled/posted to
(SSRF into LAN services; push endpoint also published in DHT, H6).
Patch: never overwrite expected fingerprint/identity without explicit user
confirmation + verified-flag reset + safety-number recompute; ignore mDNS
fingerprints for peers that already have one; sign invites with the identity
signing key over `endpoint_id‖fingerprint‖addrs‖expiry`; reject private/
loopback invite addresses and push URLs unless user confirms; require
https push endpoints.

### H5. Store: metadata plaintext, word-index dictionary, no key check, rollback, rekey doesn't erase
`aether-store/src/store.rs:78-130, 145-175, 320-365`
- Keys/ids, `msg_by_conv` (conversation + timestamp + message id) and
  `word_index` are plaintext. Word index is **unsalted BLAKE3(word)** —
  dictionary-reversible; leaks vocabulary + which messages share words.
  Claim "ids are not secret" is false when ids are endpoint/fingerprint-derived.
- `Store::open` never verifies the key (no canary/header): wrong key opens
  fine, new writes get encrypted under the wrong key mixed into the DB.
- AAD `table:key` is good, but no version/key-id/monotonic counter: old
  ciphertext for a key can be rolled back; index tables are unauthenticated
  (inject/delete index rows); deleted/rekeyed values remain in redb free
  pages — `rekey` holds **all plaintext in RAM** and old ciphertext pages
  are not vacuumed/wiped, so rekey/delete is not erasure.
- Single key + random 96-bit nonce for every record write ever (reactions,
  status flips…): nonce-collision bound is a lifetime budget, undocumented.
- `list_*` decrypts everything; one corrupt record fails the whole list;
  unbounded memory. No file/dir permissions set on the DB itself.
Patch: header record with salt+KDF params+key-check canary; per-record
subkey `HKDF(db_key, table‖key)` or XChaCha; keyed word index
`BLAKE3::keyed_hash(index_key, word)` (or drop word index); encrypt index
values; vacuum/compact + overwrite after rekey/delete (document flash
limits honestly); paginate lists; 0600 DB + 0700 dir.

### H6. DHT/mDNS: IP + push endpoint published by default
`aether-p2p/src/dht.rs`, `discovery.rs`, app defaults (`use_dht=true`)
Default-on DHT publishes direct IPs (unfiltered) and the push endpoint in a
signed pkarr record under a **stable endpoint id** (derived from store key):
permanent tracking, online-presence oracle for anyone who knows the id,
lookup-interest leakage to bootstrap/DHT nodes, Eclipse/Sybil = availability
+ traffic analysis (record signature itself is verified — poisoning a
victim's record needs their key; stale-record replay is bounded only by
pkarr `CacheFirst` + 1 h TTL, no app-level freshness check). mDNS advertises
endpoint id + identity fingerprint to the whole LAN. Relay/STUN are opt-in
(good), but custom relay URL allows `http://` and invite/DHT push URLs are
posted to without SSRF filtering.
Patch: default DHT off or explicit first-run consent (notice exists — make
it blocking); publish relay-only addresses when a relay is configured;
rotate endpoint id per identity reset; freshness-check record timestamp;
https-only relay/push (push endpoints are now https-or-loopback in
`aether-push`; relay URLs still need the same treatment).

### H7. Envelope/session: cross-conversation injection, id overwrite, no dedup/monotonicity
`session.rs:1105-1220`, `envelope.rs`
Ratchet AEAD AAD is a constant (`b"aether ratchet message v1"`) — not bound
to sender/recipient/conversation (envelope.rs's AAD-bound variant is unused
by the session path). `handle_frame` checks `envelope.sender == transport
peer` (good) but not conversation membership: a peer can inject a message
into **any** conversation id (group, other direct chat). `persist_message`
upserts by message id with no dedup: resending an existing id (incl. the
victim's own sent message, or a deleted/edited one) overwrites body/sender —
resurrection/tampering. Receipts can downgrade status; pin-state is
last-writer-wins with no monotonic `updated_millis` check; `version` unchecked;
multiple frame kinds in one envelope silently prioritised. Group: any member
with a session can `receive_group_key` overwrite the group key at **any epoch**
(rollback to a known old key, or epoch=2^32−1 to brick rotation), and
`handle_group_key_frame` overwrites title/members/admins/owner from
unauthenticated frame metadata; group ciphertext replay duplicates messages
(no message id inside group AEAD plaintext, sender not in AAD).
Patch: AAD = `v2‖sender_fp‖recipient_fp‖conversation_id`; reject if sender
∉ conversation members; insert-if-absent for message ids (same id+same hash
= duplicate ack, different hash = reject); monotonic checks for
receipt/pin/edit/delete; group epoch must be `current+1` (or 0 for new group
from an authorised inviter), metadata only from owner/admin and only with
the key frame that matches; group plaintext = `msg_id‖sender‖ts‖body`,
dedup on msg_id.

### H8. DoS caps: fragments, frames, handshakes, queues
`transfer.rs:340-460`, `protocol.rs:150-215`, `aether-app` reassemblers map
- `Reassembler::new(total)` accepts any `total: u32`; `accept` caps neither
  chunk size (16 MiB frame ⇒ one "64 KiB chunk" can be 16 MiB) nor total
  bytes; `missing_chunks()` allocates `Vec<u32>` of size `total` (up to
  16 GiB) and error strings format it. App keeps an **unbounded**
  `HashMap<Uuid, Reassembler>` with no per-peer/global cap, no TTL, no
  auth (C1) ⇒ trivial RAM exhaustion by strangers. `MAX_FILE_BYTES=4 GiB`
  in transfer.rs vs app `MAX_FILE_BYTES=100 MiB` — inconsistent.
- Frame cap 16 MiB × mpsc 128 = 2 GiB queued; `read_exact` has no timeout
  (slowloris), unbounded connections/streams per peer, JSON tried as
  CallSignaling→Chunk→FileHeader→Value on every 16 MiB frame (CPU).
- Skipped-key store: 1000/ratchet but unbounded ratchets/peers; gap check
  allows finalize(1000)+step(1000) HKDF steps per message.
Patch:
```rust
impl Reassembler{ pub fn new(id:Uuid,total:u32)->Result<Self>{
  if total==0||total>MAX_CHUNKS{Err(...)} } // MAX_CHUNKS=65536, app: 16384
  fn accept(&mut self,c:Chunk)->Result<()>{
    if c.data.len()>CHUNK_SIZE+OVERHEAD{Err(...)} ... } }
```
plus global reassembler budget (e.g. ≤8 transfers, ≤256 MiB buffered,
per-peer ≤2, 10-min TTL), frame cap 1 MiB for non-media, read timeouts,
per-peer connection/frame rate limits, bounded pending-handshake map.

---

## MEDIUM

- **M1 KEM combiner** (`kem.rs:218-228`): `BLAKE3(mlkem_ss‖x_ss)` — no domain
  separation, no binding to public keys/ciphertexts (hybrid-KEM combiners
  should include ct/pk, cf. X-Wing). Use HKDF/BLAKE3-derive-key with
  transcript. Encapsulate does no ML-KEM pk modulus check (FIPS 203) —
  comes free with `ml-kem` migration (C4).
- **M2 Signatures** (`sig.rs`): same raw message signed by both schemes, no
  context/domain (cross-protocol reuse); Ed25519 `verify` not `verify_strict`
  (small-order/malleability). Use FIPS 204 ctx = domain tag + Ed25519 over
  `tag‖msg`, `verify_strict`.
- **M3 Identity serialisation**: expanded PQ secrets stored (2400+4032 B)
  instead of seeds; `Identity::to_bytes` returns plain `Vec<u8>` copied
  around (`PersistedIdentity: Clone+Debug`, hex in backups); parsing via
  re-implemented field reader in `session.rs` instead of accessors.
  Zeroizing wrapper type; seed-form after C4.
- **M4 Zeroization**: `zeroize`/`subtle` are dependencies but unused in
  crypto/store. Ratchet/group/session keys `Clone`, `Debug` prints keys,
  old chain keys overwritten by assignment only. Derive `ZeroizeOnDrop`
  where feasible, manual redacted `Debug`, constant-time fingerprint compare.
- **M5 Persist** (`persist.rs`): file written then chmod 0600 (TOCTOU window,
  symlink-follow, non-atomic, no fsync); salt not in AAD; Argon2 params not
  stored (can't upgrade); keychain key as hex `String`; global
  service/account shared across profiles; silent keychain→passphrase
  downgrade; deleting keychain+file silently mints a new identity.
  App doesn't even use `IdentityStore` (own `identity.bin` path) — two
  divergent implementations, delete one.
- **M6 Ratchet availability**: state is in-memory only — restart loses all
  sessions (re-handshake required, queued messages re-encrypted under new
  session with same id → H7 dedup matters); simultaneous rotation diverges
  (documented); only previous header key kept; no PQ ratchet — post-compromise
  security after initial handshake is X25519-only (harvest-now-decrypt-later
  for long sessions; periodic full re-handshake is the mitigation, enforce
  a max session age/message count, not just `should_rekey` at 100).
- **M7 Update verification: client added, app glue pending.** The delta
  update client in `aether-push/src/update.rs` checks GitHub Releases,
  validates the manifest (app id, monotonic versionCode, tag-pinned
  https URLs), applies `AEDLT001` deltas only on an exact base match,
  and verifies size + SHA-256 + signing-certificate set against the
  installed app, fail-closed, before any install intent. The manifest
  itself is unsigned: trust roots are TLS to GitHub plus the
  certificate pin (a release attacker still needs the signing key).
  Remaining: app-layer wiring + install intent, and the Android
  signing key must be private/rotated before public distribution;
  `versionCode=1` forever breaks update ordering.
- **M8 Android**: manifest is good (`allowBackup=false`, `debuggable=false`,
  cleartext off, FileProvider not exported). Gaps: exported UnifiedPush
  receiver/service accept broadcasts from any app (wake/endpoint spoofing —
  validate distributor), no `dataExtractionRules`/screen-capture protection
  for safety-number/QR screens (`FLAG_SECURE` optional), passphrase in
  env var `AETHER_PASSPHRASE` + stdin echo (desktop), min passphrase 8 chars
  with Argon2 19 MiB is weak for a stolen backup file (backup = full identity
  + all messages; raise KDF + length, warn).
- **M9 Misc**: `derive_key` ignores HKDF expand error (fine at 32 B);
  envelope plaintext header leaks sender+conversation to relays (session path
  doesn't use it — delete or document); typing/receipt metadata; group key
  `Clone+Debug` with pub field; `inject_frame` public API lets any in-process
  caller forge peer frames (test-only gate it).

## What is already good (keep)
Hybrid PQ+classical design with both signatures required; fresh KEM
encapsulation + ephemerals per session; signature verified before decap;
ratchet skipped-key bound + gap rejection; store AAD `table:key`; Argon2id
in app key wrap + atomic rename; DHT record signature + endpoint-id check;
blocked-peer drop first; QR scan requires explicit Add tap; relay/STUN
opt-in; manifest hardening; honest "not audited" comments in crypto crate.

## P0 order (wire-breaking together, bump versions)
1. C1 auth+path fix (ship alone immediately if needed — not wire-breaking
   for honest peers if chunk auth is added as v2 with reject-unknown).
2. C4 PQ migration + C2 safety numbers + H1/H2/H3 handshake/ratchet v2 +
   H7 AAD/dedup — one coordinated v2 break, identities regenerate.
3. C3 decrypt-on-copy (compatible, ship anytime), C5/H5 store header +
   key-file deletion + side-files into store (migration on launch).
4. H4 trust-anchor overwrite rules, H8 caps, H6 DHT consent/defaults.
5. CI: `cargo audit`, `cargo deny`, Wycheproof/ACVP vectors, fuzz
   envelope/ratchet/invite parsers, reflection+replay+traversal regression tests.
