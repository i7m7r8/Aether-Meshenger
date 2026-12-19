# aether — Pure P2P Messenger (Rust rewrite)

> **Quantum-resistant • Zero infrastructure • 4K video • Crystal audio • Signal-like UI**
>
> Pure Rust, backend + frontend + API, Slint UI, cross-platform.
> No accounts, no phone number, no message server, no call server.

This is a **complete rewrite from scratch** of the old aether (Kotlin +
Rust FFI + Gradle). The old stack is not used here: no Kotlin, no
Gradle, no Java, no UniFFI, no Android-only build.

## Free software

aether is **free software, free forever**: licensed under the
[GPL-3.0-or-later](LICENSE), with the full source in this repository
and no proprietary component. Concretely:

- **Truly serverless.** There is no aether server: no accounts, no
  phone number, no message server, no call server. Your identity is
  your public key, and messages and calls go directly peer to peer
  over iroh QUIC. A relay is used only if *you* opt in (or point the
  app at a relay you run yourself), and it forwards encrypted
  packets only — it cannot read anything.
- **No tracking, no ads.** The app contains no telemetry, no
  analytics, and no ads, and there is no aether server to phone
  home to. Default-on network contacts, all disclosed in
  Settings: DHT discovery (publishes a signed pkarr record with
  your direct addresses, including LAN addresses, and your push
  wake endpoint, so peers can find you by endpoint id — turn it
  off in Settings), a launch-time STUN reflexive probe to public
  Google/Cloudflare servers while DHT is on (they learn your
  public address only), LAN mDNS (broadcasts endpoint id +
  identity fingerprint locally), an automatic GitHub Releases
  update check at launch (GitHub learns IP + timing), and — if
  a UnifiedPush distributor is installed — wake-ping
  registration with it. Relay and call STUN are strictly opt-in.
- **Quantum-resistant crypto.** Hybrid post-quantum key agreement
  (ML-KEM-768 + X25519) and signatures (ML-DSA-65 + Ed25519), Double
  Ratchet forward secrecy, Noise IK handshake — all implemented in
  pure Rust in `crates/aether-crypto/`.
- **Built from source.** Every dependency is a free-software crate
  from crates.io with a pinned version in `Cargo.lock` (no git or
  proprietary dependencies, no closed binaries); the Android APK is
  assembled from the same Rust code with cargo-apk2, no Gradle.

## What this is

A peer-to-peer messenger where:

- Your identity **is** your public key. No username, no phone number,
  no account to create, no server that knows who you are.
- Messages and calls go **directly peer to peer** over iroh QUIC.
  A relay is used only if *you* opt in, and only to forward encrypted
  packets for NAT traversal — it cannot read anything.
- Encryption is hybrid post-quantum: **ML-KEM-768 + X25519** for key
  agreement, **ML-DSA-65 + Ed25519** for signatures, Double Ratchet
  for forward secrecy, Noise IK for the handshake, ChaCha20-Poly1305
  for messages, BLAKE3 for fingerprints.
- Storage is local-first and encrypted (`redb` + ChaCha20-Poly1305).
  The store key is derived from your passphrase with Argon2id.
- UI is Slint, dark and Signal-like, on desktop today and packaged
  for Android as a real APK (see below), cross-platform by design.

## What works now

- **Crypto** — hybrid KEM / signatures, AEAD, Double Ratchet and
  Noise IK handshake, all with round-trip tests (`cargo test -p aether-crypto`).
- **P2P** — iroh endpoint binding in local-only mode with a stable
  endpoint id (the node secret is derived from the store key),
  length-prefixed frames, invite parsing, known-peer cache.
- **Store** — encrypted redb store: contacts, conversations, messages,
  groups, settings, media index, with a test that the file on disk
  contains no plaintext.
- **Messaging** — message types (text, image, video, voice, file, GIF,
  sticker, replies, reactions), envelopes, short online retry queue, receipts
  and typing types, session that persists messages.
- **Media** — Opus 48 kHz audio (real encode/decode test), call state
  machine, video config up to 4K, WebRTC peer-connection creation
  with the `webrtc` 0.21 API, signalling types over P2P.
- **App** — Slint UI wired end to end to the store, messaging
  session, P2P node and call session:
  - Identity is created once and persisted encrypted
    (`identity.bin`) with its secrets, so the same fingerprint
    appears on every launch and the restored identity can sign
    and decapsulate after a restart. Backups store the same
    full identity.
  - Chat list, messages, and contacts load from the encrypted
    store; empty states are real (no sample chats).
  - Add Contact from a real invite (endpoint id + direct
    addresses), parsed by the P2P known-peer cache.
  - Send text (ratchet-encrypted through the messaging session
    and sent over P2P while the peer is online; a short
    2-minute in-session retry, then marked failed — Aether is
    online-only, with no offline mailbox or store-and-forward),
    replies, toggleable reactions, and
    full-text search across stored messages. Incoming frames are
    handled by a background node task that owns the P2P node.
  - Voice, file, image and video sending through a real file
    dialog; there is no fixed file-size limit — files are
    transferred in 64 KiB chunks and reassembled on disk, so
    larger files just take more time, data and storage.
  - A shipped sticker pack (8 PNGs) and GIF pack (2 GIFs) under
    `crates/aether-app/assets/`; sending one sends the real file
    bytes as a media message.
  - Call screen with working mute / camera / screen-share toggles
    on a real `CallSession`, plus real WebRTC peer-connection and
    offer creation; incoming offers are answered from the receive
    path (answer + ICE + hangup), and End Call ends it.
  - Settings screen with editable display name, notifications,
    read receipts, typing indicators, max video quality, relay URL
    and opt-in relay — all persisted. A custom relay URL is used
    at startup (next launch) via `bind_with_relay_and_key`, with
    fallback to the opt-in n0 relay. Backup export / import
    (Argon2 + ChaCha20-Poly1305, versioned) and safety-number
    verification for the selected peer (shows the stored number
    when one was exchanged; a v2 invite carries the peer's identity
    fingerprint, so the number is computed at add time, while a v1
    invite carries only the endpoint id and the number is unavailable
    until the fingerprint is exchanged).

## Honest limits

- **4K video** depends on the camera and network: the configuration
  supports up to 4K60, but a device that cannot capture or encode 4K
  will negotiate lower.
- **Groups** are gossip/fan-out based: the sender sends one copy per
  member. Group key agreement is implemented in the messaging layer
  (`GroupSession` + `MessagingSession::create_group` /
  `distribute_group_key` / `receive_group_key` /
  `encrypt_group_message`, with rekey on member add/remove, tested
  including removal blocking the old key). Group creation is wired
  in the app UI (Groups page: name, member picker, create, add/remove
  members, group messages). There is no fixed member limit:
  capacity is dynamic — every message/rekey costs one send
  per member, so very large groups get slower on the
  sender's device/network instead of anyone being refused.
- **Per-conversation key agreement**: Double Ratchet sessions are
  established by a real hybrid KEM (ML-KEM-768 + X25519) + Noise IK
  handshake exchanging fresh ephemeral DH keys (signed with the
  hybrid ML-DSA-65 + Ed25519 identity), with the ratchet root
  HKDF-derived from the handshake hash + KEM secret, and rekeying
  after 100 messages or on demand. Public identities are exchanged
  first (`aether-public-identity-v1`) and checked against the
  fingerprint from the v2 invite / mDNS TXT record. Live P2P dials
  are not tested in this sandbox (UDP is blocked here), so
  end-to-end tests fall back to direct frame delivery.
- **Call signalling**: the peer connection and SDP offer are
  created for real, the offer is sent over P2P as
  `CallSignaling::Offer`, and gathered ICE candidates are
  forwarded over P2P the same way. Incoming offers are answered
  from the receive path (`handle_call_signaling`: answer + ICE
  forwarding + hangup), and the call screen refreshes on incoming
  signalling. Media flow / connected state is not asserted in
  tests (it needs a live peer and working UDP).
- **Custom user-run relay**: the relay URL from settings is used at
  startup — the node binds through it with
  `bind_with_relay_and_key` (same endpoint id as local mode). If the
  custom relay fails, the node binds local-only instead (same
  endpoint id, no relay) and says so — "Custom relay failed —
  running without a relay; check the URL" — it never silently
  falls back to the opt-in n0 relay. The n0 relay is used only
  when the relay is on and no custom URL is set. Changing the URL
  takes effect on the next launch.
- **Call STUN off by default**: calls gather host candidates only.
  Call STUN (public Google server `stun:stun.l.google.com:19302`,
  NAT discovery only) is opt-in in Settings; TURN is used only
  when the user configures one. Separately, while DHT discovery
  is on, node bind probes public STUN servers (Google +
  Cloudflare) once at launch for the reflexive address peers
  dial; turning DHT off stops that probe too.
- **Identity restore**: the full identity (secrets included) is
  persisted encrypted in `identity.bin` and restored on launch,
  so signing and decapsulation work after a restart; backups store
  the same full identity. A legacy version-1 file (public keys
  only) is replaced with a full identity on first load, and its
  fingerprint changes once.
- **mDNS / DHT discovery**: manual invite exchange + known-peer
  cache work, and the app starts a real mDNS browser at startup
  (`MdnsDiscovery` via `mdns-sd`) with a "Nearby on LAN" list in
  the Contacts view. Advertisements carry the device's real LAN
  IPv4 address (private ranges preferred: 192.168/16, 10/8,
  172.16/12), falling back to loopback only when no LAN address
  exists — so discovered peers dial a reachable address. Pkarr/DNS
  lookup (opt-in only) is not built.
- **No audit**: the crypto is real, tested code, but it has not been
  independently audited. Do not rely on it for life-or-death
  communications yet.
- **Android APK**: the packaging is real (manifest, icon, cargo-apk2
  config, CI `android-apk` job) but no APK has been built or run yet —
  this sandbox has no NDK, so the first CI build is still unproven.
  On Android the store key uses the encrypted-file fallback
  (`store-key.bin`, 0600, in the app-private data directory) because
  the keyring Android Keystore backend has never been exercised by
  this app. The passphrase can be set from the Settings page (it
  wraps the same store key with Argon2id, exactly as the
  command-line prompt does), and a locked store shows an unlock
  screen in the app instead of failing at startup. The sticker/GIF
  pickers read the shipped APK assets through `android::read_asset`
  (NDK AssetManager), and mDNS advertisements carry the device's
  real LAN IPv4 address and the node's bound UDP port. The
  camera/mic/screen capture backend is not built yet. See
  [`crates/aether-app/android/README.md`](crates/aether-app/android/README.md).

## Quick start

```bash
# Rust 1.80+ (stable toolchain recommended)
cargo fmt --check
# SLINT_COMPILER_DENY_WARNINGS=1: zero warnings covers the Slint
# compiler too, not just rustc/clippy — any Slint diagnostic fails
# the build. CI sets it globally (.github/workflows/rust-ci.yml);
# set it locally to reproduce CI. See
# docs/audit/slint-compile-zero-warnings.md.
SLINT_COMPILER_DENY_WARNINGS=1 cargo clippy --workspace --all-targets -- -D warnings
SLINT_COMPILER_DENY_WARNINGS=1 cargo test --workspace
cargo run -p aether-desktop
```

### Data directory and passphrase

Data lives in the OS data directory by default
(`~/.local/share/aether` on Linux, the equivalent on macOS /
Windows). Override with `AETHER_DATA_DIR`:

```bash
AETHER_DATA_DIR=$HOME/.aether cargo run -p aether-desktop
```

The store key is derived from your passphrase with Argon2id.
Set it with `AETHER_PASSPHRASE`, or enter it once on the first
interactive run (it is kept only in memory afterwards):

```bash
AETHER_DATA_DIR=$HOME/.aether AETHER_PASSPHRASE='correct horse battery staple' cargo run -p aether-desktop
```

With no passphrase available on a non-interactive first run, a
random 32-byte key is generated and stored in the OS keychain
(`aether` / `store-key`); if no keychain is available it is stored
in `store-key.bin` with owner-only (0600) permissions and the app
logs a clear warning that this is a local-only fallback. There is
no hard-coded passphrase. Lose the passphrase (and the keychain /
key file) and the store cannot be opened.

The identity is stored encrypted in `identity.bin` in the same
data directory, and the P2P endpoint id is stable across launches
in local mode because the node secret is derived from the store
key. Your invite text is shown in Settings — share it with a peer
so they can add you.

### Backup

Settings has Export backup / Import backup. A backup is a
versioned JSON payload (identity, settings, contacts,
conversations, messages) encrypted with ChaCha20-Poly1305 under a
key derived from the backup passphrase with Argon2id. Import
validates the version, decrypts, restores every record, and saves
the restored identity; restart after an import to use the
restored identity.

### Limits

No fixed product caps (Jami-style): group/channel size,
group-call participants, contacts, linked devices, poll
options, scheduled messages and file size have no fixed
limit — capacity adapts to device, network and storage,
and quality adapts down as mesh fan-out grows. What
remains are documented safety bounds against flooding /
resource exhaustion (transport frame and reassembly
bounds, in-flight transfer count + disk budget, flood
rate guards, volunteer live-relay quotas the relay
chooses) and protocol format bounds (DHT record sizes,
identifier formats). See `docs/audit/unlimited-core.md`,
`docs/audit/unlimited-ui.md` and
`docs/audit/unlimited-caps.md`.

Android cross-check and APK (no Gradle / Kotlin / Java — pure Rust).
The `ring` and `opus` crates compile C code, so the Android NDK
clang is required:

```bash
rustup target add aarch64-linux-android
# with NDK r30 LTS (30.0.16248370, latest stable Dec 2026) installed,
# point cc-rs at its clang (API 26 wrapper = minSdk):
export CC_aarch64_linux_android="$ANDROID_HOME/ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$ANDROID_HOME/ndk/30.0.16248370/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
cargo check -p aether-crypto -p aether-p2p -p aether-store -p aether-messaging -p aether-media --target aarch64-linux-android
```

CI installs the NDK itself for this job (see `.github/workflows/rust-ci.yml`:
NDK 30.0.16248370, build-tools 37.0.0, platform android-37.2).

The Slint app also packages as a real Android APK
(`crates/aether-app/android/`): the entry point is
`crates/aether-app/src/android.rs` (`android_main`, Slint 1.19
`backend-android-activity-06`), the manifest is
`android/AndroidManifest.xml` (package `com.aethermesh.p2p.qzkxvm`,
min SDK 26, target SDK 37), and [cargo-apk2](https://crates.io/crates/cargo-apk2)
assembles the APK from the `libaether.so` cdylib — no Gradle, no
Kotlin. The APK runs the same app as desktop: same store, identity,
P2P node and Slint UI. Build it locally with the NDK above plus
`cargo install cargo-ndk --version 4.1.2 --locked` +
`cargo install cargo-apk2 --version 1.6.0 --locked`:

```bash
cd crates/aether-app
cargo ndk --platform 26 -t aarch64-linux-android build --lib
cargo apk2 build --target aarch64-linux-android
```

CI builds the aarch64 debug APK on every push (`android-apk` job)
and uploads it as the `aether-android-apk` artifact. Full details,
including the permissions, the store-key fallback on Android, and
what is not yet proven, are in
[`crates/aether-app/android/README.md`](crates/aether-app/android/README.md).

## Project structure

```text
aether-rewrite/
├── Cargo.toml                  # workspace (resolver 2)
├── crates/
│   ├── aether-crypto/          # hybrid PQC, ratchet, Noise IK, AEAD
│   ├── aether-p2p/             # iroh QUIC, frames, discovery
│   ├── aether-store/           # encrypted redb store
│   ├── aether-messaging/       # messages, groups, receipts, queue
│   ├── aether-media/           # WebRTC, Opus, video, calls
│   └── aether-app/             # Slint UI binary (ui/app.slint, assets/)
│       ├── src/android.rs      # Android entry point (android_main)
│       └── android/            # APK packaging: manifest, icon, cargo-apk2
├── .github/workflows/ci.yml
├── ARCHITECTURE.md
└── LICENSE                     # GPL-3.0-or-later
```

## Security

- Safety numbers: compare them out of band with a peer before
  trusting a conversation. If they change, stop and re-verify.
- The relay (if you enable it) forwards encrypted packets only.
- Report security issues privately; do not open a public issue
  with exploit details.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
