# AetherMesh — খাঁটি P2P মেসেঞ্জার (Rust)

> **কোয়ান্টাম-প্রতিরোধী • কোনো সার্ভার নেই • Signal-এর মতো UI • EN + বাংলা**
>
> খাঁটি Rust core + Slint UI, সব প্ল্যাটফর্মে চলে। অ্যাকাউন্ট নেই,
> ফোন নম্বর নেই, মেসেজ সার্ভার নেই, কল সার্ভার নেই।
>
> English version: [README.md](README.md)

পুরনো AetherMesh (Kotlin + Gradle)-এর সম্পূর্ণ নতুন করে লেখা
সংস্করণ। অ্যাপের লজিক, ক্রিপ্টো, নেটওয়ার্ক আর UI — সব Rust;
Kotlin নেই, Gradle নেই। Android-এ শুধু যেখানে Android বাধ্য করে
সেখানে অল্প Java glue আছে (VPN service, কল/নোটিফিকেশন service,
বায়োমেট্রিক, TalkBack bridge, MediaCodec ভিডিও transcode, file
provider) — দেখুন `crates/aether-app/android/java/`।

**সৎ অবস্থা:** নিচের ফিচারগুলো এই tree-তে implement করা এবং
unit/standalone test-এ ঢাকা, কিন্তু pure-Rust build এখনো মালিকের
দুই-ফোন device test পাস করেনি, আর pure-Rust release APK এখনো
দেওয়া হয়নি। CI green + device proof-ই রায়, এই README নয়।
প্রতি ফিচারের audit ও সৎ সীমা `docs/audit/`-এ আছে (১৩৯+ নথি)।

## ফ্রি সফটওয়্যার

AetherMesh **ফ্রি সফটওয়্যার, চিরদিন ফ্রি**: লাইসেন্স
[GPL-3.0-or-later](LICENSE), পুরো source এই repository-তে,
proprietary কিছু নেই, tracking নেই, বিজ্ঞাপন নেই, telemetry নেই।

- **সত্যিই serverless।** AetherMesh-এর কোনো সার্ভার নেই:
  অ্যাকাউন্ট নেই, ফোন নম্বর নেই, মেসেজ/কল সার্ভার নেই। আপনার
  পরিচয়ই আপনার public key। মেসেজ ও কল iroh QUIC দিয়ে সরাসরি
  peer-to-peer যায়; খোঁজাখুঁজি (rendezvous) হয় public BitTorrent
  Mainline DHT দিয়ে (BEP5/BEP44, pkarr record), Jami-র মতো, সঙ্গে
  LAN discovery নেই, শুধু online DHT। Relay শুধু আপনি চালু করলে বা নিজেরটা দিলে ব্যবহৃত
  হয়, আর তা শুধু encrypted packet পাঠায়।
- **Default-on network যোগাযোগ, সব Settings-এ জানানো আছে:**
  DHT discovery (signed pkarr record-এ direct address, LAN address
  ও push wake endpoint থাকে; বন্ধ করা যায়), DHT চালু থাকলে
  launch-এ public Google/Cloudflare STUN probe
  (endpoint id + identity fingerprint), launch-এ GitHub Releases
  update check, আর UnifiedPush distributor থাকলে wake
  registration। Relay ও call STUN opt-in। Core messaging-এ
  Firebase/FCM নেই।
- **কোয়ান্টাম-প্রতিরোধী ক্রিপ্টো।** Hybrid ML-KEM-768 + X25519
  key agreement, ML-DSA-65 + Ed25519 signature, Double Ratchet,
  Noise IK, ChaCha20-Poly1305, BLAKE3 — খাঁটি Rust,
  `crates/aether-crypto/`-তে। এখনো স্বাধীন audit হয়নি;
  জীবন-মরণ যোগাযোগে এর উপর ভরসা করবেন না।
- **Source থেকে build।** সব dependency crates.io-র crate,
  `Cargo.lock`-এ pinned (সর্বশেষ stable, edition 2024,
  Rust 1.100.1); Android APK cargo-apk2 দিয়ে তৈরি, Gradle ছাড়া।

## যা implement করা আছে

### মেসেজিং
- 1:1, group ও channel চ্যাট; contact request → accept-ই যথেষ্ট
  (দুই দিক থেকে verify লাগে না); ঐচ্ছিক `name.42` username DHT-তে
  publish/lookup হয় (পরিচয় তবু key-ই)।
- Text, ছবি, ভিডিও, voice, file, GIF, sticker, reply, reaction,
  poll, edit/delete (নিজের জন্য + সবার জন্য), pin, forward,
  multi-select, view-once, disappearing message, scheduled send,
  draft, typing indicator (rich action সহ), delivered/read/seen
  receipt (reciprocity সহ), presence (online/away/offline,
  privacy picker)।
- Sealed sender, frame padding, cover traffic, capability
  negotiation, safety number ও বদলালে alert, নতুন device-এ
  signed key rotation, app lock (PIN/বায়োমেট্রিক), registration
  lock, screenshot block, incognito keyboard।
- **সার্ভার ছাড়াই offline delivery:** encrypted, chunk করা
  public-DHT mailbox (BEP44) — মেসেজ, media, story, SOS,
  group/channel media ও key-rotation gossip-এর জন্য। Sender
  offline হয়ে যেতে পারে; receiver online হলেই fetch করে
  decrypt করে দেখবে। Storage-check helper deposit যাচাই করে
  expiry-র আগে আবার seed করে। সৎ সীমা: প্রতি DHT record ~1 KB
  (বড় file মানে অনেক record, ধীর হতে পারে), DHT retention
  best-effort, ১০০% delivery-র গ্যারান্টি নেই।
- Search: indexed word + trigram + typo-tolerant smart search,
  filter chip (sender/date/type), প্রতি মেসেজের snippet ও
  jump-to-message, saved/recent search। BN↔EN dictionary ও
  compose chip। Chat folder, archive, mute duration,
  notification profile।
- পাঠানোর সময় metadata strip (EXIF/GPS, document property,
  streaming, fail-closed), attachment filename privacy, media
  send quality (Standard/High/Original; ছবি downscale + Android
  MediaCodec ভিডিও transcode, progress ও cancel সহ)।

### কল ও media
- 1:1 audio/video/screen-share কল, সব নিজের device-এ call
  forking, answered-elsewhere sync, search + CSV export সহ call
  history, incoming-call full-screen notification।
- Group call peer relay tree দিয়ে (participant-এর কোনো নির্দিষ্ট
  cap নেই; fan-out uplink অনুযায়ী বদলায়), SFrame media
  encryption, প্রতি frame-এ authorship signature, active-speaker
  spotlight, spatial audio room, adaptive quality।
- Story (text/ছবি/ভিডিও, draft autosave + sync, ভিডিও trim),
  collaborative whiteboard (stroke, text, shape, ছবি, z-order,
  move/resize/rotate — CRDT), trail ও geofence সহ live location,
  trusted circle সহ emergency SOS mesh।
- Mesh VPN (Android VpnService TUN, শুধু peer route)।

### Device, backup, update
- Linked device ও fan-out sync: মেসেজ, edit/delete, read state,
  draft, folder/mute/archive, privacy settings, call history,
  saved search, notification profile (opt-in)।
- Encrypted local store (`redb` + ChaCha20-Poly1305, Argon2id
  passphrase / OS keychain / Android Keystore)। Streaming
  encrypted backup v4 (media সহ, constant memory; পুরনো v1–v3
  import চলবে), free-space precheck।
- GitHub Releases থেকে delta update ও in-app install। Storage
  manager, প্রতি চ্যাটের cleanup ও auto-delete।

### UI ও accessibility
- Signal-fidelity Slint UI (layout/interaction, নিজস্ব asset),
  সর্বত্র English + বাংলা (৮৬০+ string), skin tone ও
  BN/Banglish search সহ Emoji 18.0 sheet, connection
  constellation, message journey / delivery planner।
- TalkBack bridge (virtual hierarchy, scroll ও long-press
  action, collection info), WCAG AA contrast, font scaling,
  reduced motion। Device-এ TalkBack run এখনো বাকি।

### সীমা
কোনো নির্দিষ্ট product cap নেই (Jami-র মতো): group/channel-এর
আকার, group-call participant, contact, linked device, poll
option, scheduled message ও file size — কোনোটারই cap নেই;
ক্ষমতা device, network ও storage অনুযায়ী বদলায়। যা থাকে তা
anti-DoS safety bound (transport/reassembly, flood guard) আর
protocol format (DHT record-এর আকার, identifier format)।
দেখুন `docs/audit/unlimited-*.md`। দুই দিকেই hard CGNAT হলে
relay লাগতে পারে; group call bandwidth-এ সীমিত, কৃত্রিম
সংখ্যায় নয়।

## Quick start

```bash
# Pinned toolchain: rust-toolchain.toml (Rust 1.100.1, edition 2024)।
# Push-এর আগে (guard baseline + feature tombstone guard):
python3 tools/prepush_guard.py
cargo fmt --all -- --check
SLINT_COMPILER_DENY_WARNINGS=1 cargo clippy --workspace --all-targets -- -D warnings
SLINT_COMPILER_DENY_WARNINGS=1 cargo test --workspace --all-targets
SLINT_COMPILER_DENY_WARNINGS=1 cargo test --workspace --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --lib --no-deps
cargo run -p aether-desktop
```

Data OS data directory-তে থাকে (Linux-এ `~/.local/share/aether`);
`AETHER_DATA_DIR` দিয়ে বদলানো যায়। Store key আসে passphrase
থেকে (`AETHER_PASSPHRASE` বা interactive entry, Argon2id) অথবা
OS keychain / Android Keystore-এর generated key থেকে। Identity
encrypted `identity.bin`-এ থাকে; endpoint id প্রতি launch-এ একই
থাকে। Passphrase ও keychain দুটোই হারালে store খোলা যাবে না।
Invite text Settings-এ আছে।

### Android

Package `com.aethermesh.p2p.qzkxvm`, version 2.0.1, min SDK 26,
target SDK 37, NDK 30.0.16248370, build-tools 37.0.0, platform
android-37.2। CI (`android-apk` job, feature-guard / fmt /
clippy / test / android-check-এর পরে) aarch64 release-profile
APK বানায়, carried-over committed debug key দিয়ে signed যাতে
Kotlin app-এর উপর install হয় — private release key-তে বদলানো
একবারের সচেতন reinstall সিদ্ধান্ত। বিস্তারিত:
[`crates/aether-app/android/README.md`](crates/aether-app/android/README.md)।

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
│   ├── aether-messaging/       # মেসেজ, group, channel, DHT mailbox
│   ├── aether-media/           # WebRTC, Opus, ভিডিও, কল
│   ├── aether-push/            # push wake (core messaging-এ FCM নেই)
│   ├── aether-app/             # Slint UI + Android glue (অল্প Java)
│   └── aether-desktop/         # aether-app-এর উপর desktop binary shim
├── tools/                      # guard, baseline, delta/update tool
├── docs/audit/                 # প্রতি ফিচারের audit + সৎ সীমা
├── docs/rust-ci-workflow.yml   # byte-identical workflow mirror
├── .github/workflows/rust-ci.yml
├── ARCHITECTURE.md
└── LICENSE                     # GPL-3.0-or-later
```

## নিরাপত্তা

- Safety number অন্য মাধ্যমে মিলিয়ে নিন; বদলালে থামুন ও আবার
  verify করুন (app বদলালে alert দেয়)।
- Relay চালু থাকলেও তা শুধু encrypted packet পাঠায়।
- নিরাপত্তা সমস্যা privately জানান; exploit-এর বিস্তারিত দিয়ে
  public issue খুলবেন না।

## লাইসেন্স

GPL-3.0-or-later। দেখুন [LICENSE](LICENSE)।
