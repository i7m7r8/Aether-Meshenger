# AetherMesh — Pure P2P Messenger (Rust)

> **Quantum-resistant • Zero infrastructure • Signal-like UI • EN + বাংলা**
>
> Pure Rust core + Slint UI, cross-platform. No accounts, no phone
> number, no message server, no call server.
>
> বাংলা সংস্করণ: [README.bn.md](README.bn.md)

A complete rewrite of the old AetherMesh (Kotlin + Gradle). The app
logic, crypto, networking and UI are Rust; there is no Kotlin and no
Gradle. Android uses a small amount of Java glue only where Android
requires it (VPN service, call/notification services, biometric
prompt, TalkBack bridge, MediaCodec video transcoding, file
provider) — see `crates/aether-app/android/java/`.

**Honest status:** the feature set below is implemented in this
tree and covered by unit/standalone tests, but the pure-Rust build
has not yet passed the owner's two-phone device test, and no
pure-Rust release APK has been delivered yet. CI green + device
proof are the verdict, not this README. Per-feature audit notes,
including known limits, live in `docs/audit/` (139+ documents).

## Free software

AetherMesh is **free software, free forever**: licensed under
[GPL-3.0-or-later](LICENSE), full source in this repository, no
proprietary component, no tracking, no ads, no telemetry.

- **Truly serverless.** No AetherMesh server exists: no accounts,
  no phone number, no message/call server. Your identity is your
  public key. Messages and calls go peer to peer over iroh QUIC;
  rendezvous uses the public BitTorrent Mainline DHT (BEP5/BEP44,
  pkarr records) like Jami, plus LAN mDNS. A relay is used only if
  you opt in or configure your own, and it forwards encrypted
  packets only.
- **Default-on network contacts, all disclosed in Settings:** DHT
  discovery (signed pkarr record with direct addresses incl. LAN
  and push wake endpoint; can be turned off), a launch STUN
  reflexive probe to public Google/Cloudflare servers while DHT is
  on, LAN mDNS (endpoint id + identity fingerprint), a GitHub
  Releases update check at launch, and UnifiedPush wake
  registration if a distributor is installed. Relay and call STUN
  are opt-in. There is no Firebase/FCM in core messaging.
- **Quantum-resistant crypto.** Hybrid ML-KEM-768 + X25519 key
  agreement, ML-DSA-65 + Ed25519 signatures, Double Ratchet,
  Noise IK, ChaCha20-Poly1305, BLAKE3 — pure Rust in
  `crates/aether-crypto/`. Not independently audited yet; do not
  rely on it for life-or-death communication.
- **Built from source.** Dependencies are crates.io crates pinned
  in `Cargo.lock` (latest stable, edition 2024, Rust 1.100.1);
  the Android APK is assembled with cargo-apk2, no Gradle.

## Implemented features

### Messaging
- 1:1, group and channel chats; contact request → accept is
  enough (no two-sided verification); optional `name.42` username
  published/looked up on the DHT (identity is still the key).
- Text, image, video, voice, file, GIF, sticker, replies,
  reactions, polls, edit/delete (for me + for everyone), pin,
  forward, multi-select, view-once, disappearing messages,
  scheduled send, drafts, typing indicators (incl. rich actions),
  delivered/read/seen receipts with reciprocity, presence
  (online/away/offline, privacy picker).
- Sealed sender, frame padding, cover traffic, capability
  negotiation, safety numbers with change alerts, signed key
  rotation to a new device, app lock (PIN/biometric), registration
  lock, screenshot block, incognito keyboard.
- **Offline delivery without a server:** encrypted, chunked
  public-DHT mailbox (BEP44) for messages, media, stories, SOS,
  group/channel media and key-rotation gossip. The sender may go
  offline; the receiver fetches and decrypts on coming online. A
  storage-check helper verifies deposits and re-seeds before
  expiry. Honest limits: ~1 KB per DHT record (large files mean
  many records and can be slow), DHT retention is best-effort,
  no 100% delivery guarantee.
- Search: indexed word + trigram + typo-tolerant smart search,
  filter chips (sender/date/type), per-message snippets with
  jump-to-message, saved/recent searches. BN↔EN dictionary with
  compose chips. Chat folders, archive, mute durations,
  notification profiles.
- Metadata stripping on send (EXIF/GPS, document properties,
  streaming, fail-closed), attachment filename privacy, media
  send quality (Standard/High/Original; photo downscale + Android
  MediaCodec video transcode with progress + cancel).

### Calls and media
- 1:1 audio/video/screen-share calls, call forking to all your
  devices, answered-elsewhere sync, call history with search +
  CSV export, incoming-call full-screen notification. When ICE
  cannot connect (hard CGNAT on both sides), call media rides a
  consenting volunteer contact's peer-relay session — sealed
  end-to-end, no TURN server needed.
- Group calls with a peer relay tree (no fixed participant cap;
  fan-out adapts to uplink), SFrame media encryption, per-frame
  authorship signatures, active-speaker spotlight, spatial audio
  rooms, adaptive quality, mesh-budget leg shedding.
- Stories (text/photo/video, draft autosave + sync, video trim),
  collaborative whiteboard (strokes, text, shapes, images,
  z-order, move/resize/rotate — CRDT), live location with trails
  and geofences, emergency SOS mesh with trusted circle.
- Mesh VPN (Android VpnService TUN, peer routes only).

### Devices, backup, updates
- Linked devices with fan-out sync: messages, edit/delete, read
  state, drafts, folders/mute/archive, privacy settings, call
  history, saved searches, notification profiles (opt-in).
- Encrypted local store (`redb` + ChaCha20-Poly1305, Argon2id
  passphrase / OS keychain / Android Keystore). Streaming
  encrypted backup v4 (media-inclusive, constant memory; legacy
  v1–v3 import retained), free-space precheck.
- Delta updates from GitHub Releases with in-app install.
  Storage manager with per-chat cleanup and auto-delete.

### UI and accessibility
- Signal-fidelity Slint UI (layout/interaction, own assets),
  English + Bengali throughout (860+ strings), Emoji 18.0 sheet
  with skin tones and BN/Banglish search, connection
  constellation, message journey / delivery planner.
- TalkBack bridge (virtual hierarchy, scroll + long-press
  actions, collection info), WCAG AA contrast, font scaling,
  reduced motion. Device TalkBack run still owed.

### Limits
No fixed product caps (Jami-style): group/channel size, group-call
participants, contacts, linked devices, poll options, scheduled
messages and file size are uncapped; capacity adapts to device,
network and storage. Remaining bounds are anti-DoS safety
(transport/reassembly, flood guards) and protocol formats (DHT
record size, identifier formats). See `docs/audit/unlimited-*.md`.
Hard CGNAT on both sides uses a volunteer contact as call relay
when one is online and known; with no volunteer reachable the
call still cannot connect. Group calls are
mesh-limited by bandwidth, never by an artificial number.

## Quick start

```bash
# Pinned toolchain: rust-toolchain.toml (Rust 1.100.1, edition 2024).
# Before pushing (guard baselines + feature tombstone guard):
python3 tools/prepush_guard.py
cargo fmt --all -- --check
SLINT_COMPILER_DENY_WARNINGS=1 cargo clippy --workspace --all-targets -- -D warnings
SLINT_COMPILER_DENY_WARNINGS=1 cargo test --workspace --all-targets
SLINT_COMPILER_DENY_WARNINGS=1 cargo test --workspace --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --lib --no-deps
cargo run -p aether-desktop
```

Data lives in the OS data directory (`~/.local/share/aether` on
Linux); override with `AETHER_DATA_DIR`. The store key comes from
your passphrase (`AETHER_PASSPHRASE` or interactive entry, Argon2id)
or a generated key in the OS keychain / Android Keystore. Identity
is stored encrypted in `identity.bin`; the endpoint id is stable
across launches. Lose passphrase + keychain and the store cannot
be opened. Your invite text is in Settings.

### Android

Package `com.aethermesh.p2p.qzkxvm`, version 2.0.0, min SDK 26,
target SDK 37, NDK 30.0.16248370, build-tools 37.0.0, platform
android-37.2. CI (`android-apk` job, after feature-guard / fmt /
clippy / test / android-check) builds the aarch64 release-profile
APK signed with the carried-over committed debug key so it
installs over the Kotlin app — rotating to a private release key
is a deliberate one-time reinstall decision. Details:
[`crates/aether-app/android/README.md`](crates/aether-app/android/README.md).

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
cargo install cargo-apk2 --version 1.6.0 --locked
cd crates/aether-app
cargo ndk --platform 26 -t aarch64-linux-android build --lib
cargo apk2 build --target aarch64-linux-android
```

## Project structure

```text
aether-rust/
├── Cargo.toml                  # workspace (resolver 3, edition 2024)
├── rust-toolchain.toml         # pinned Rust 1.100.1
├── crates/
│   ├── aether-crypto/          # hybrid PQC, ratchet, Noise IK, AEAD
│   ├── aether-p2p/             # iroh QUIC, DHT, discovery
│   ├── aether-store/           # encrypted redb store
│   ├── aether-messaging/       # messages, groups, channels, DHT mailbox
│   ├── aether-media/           # WebRTC, Opus, video, calls
│   ├── aether-push/            # push wake (no FCM in core messaging)
│   ├── aether-app/             # Slint UI + Android glue (Java, minimal)
│   └── aether-desktop/         # desktop binary shim over aether-app
├── tools/                      # guards, baselines, delta/update tools
├── docs/audit/                 # per-feature audit + honest limits
├── docs/rust-ci-workflow.yml   # byte-identical workflow mirror
├── .github/workflows/rust-ci.yml
├── ARCHITECTURE.md
└── LICENSE                     # GPL-3.0-or-later
```

## Security

- Compare safety numbers out of band; if they change, stop and
  re-verify (the app alerts on change).
- A relay, if enabled, forwards encrypted packets only.
- Report security issues privately; do not open a public issue
  with exploit details.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
