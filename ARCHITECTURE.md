# aether architecture (Rust rewrite)

## Principles

1. **No central server.** No accounts, no phone numbers, no message
   store, no call server. Peers dial each other by public key.
2. **Pure Rust.** Backend, frontend and API are all Rust. UI is Slint.
   No Kotlin, no Gradle, no Java, no UniFFI.
3. **Quantum-resistant by default.** Hybrid classical + post-quantum
   everywhere it matters, not PQC as an optional flag.
4. **Local-first.** All data lives encrypted on the device. The
   network is a transport, not a database.
5. **Honest about limits.** Anything not yet built is stated in the
   README; nothing is faked.

## Layers

```text
┌─────────────────────────────────────────────────────────────┐
│ aether-app (Slint UI)                                       │
│  chat list · chat view · calls · contacts · settings        │
│  identity persistence · backup · limits · chunked media     │
└──────────────┬──────────────────────┬───────────────────────┘
               │                      │
┌──────────────▼────────┐  ┌────────────▼──────────────┐
│ aether-messaging      │  │ aether-media              │
│  messages · groups ·  │  │  WebRTC · Opus · video ·  │
│  receipts · queue     │  │  calls · capture traits   │
└──────┬────────────────┘  └────────────┬──────────────┘
       │                                │
┌──────▼────────────────────────────────▼───────────────┐
│ aether-p2p (iroh QUIC)                                 │
│  direct connections · frames · discovery · relay (opt) │
└──────┬────────────────────────────────────────────────┘
       │
┌──────▼────────────────┐  ┌───────────────────────────┐
│ aether-crypto         │  │ aether-store (redb)       │
│  ML-KEM + X25519 ·    │  │  encrypted records ·      │
│  ML-DSA + Ed25519 ·   │  │  contacts · messages ·    │
│  Ratchet · Noise IK · │  │  groups · settings · media│
│  ChaCha20-Poly1305    │  │                           │
└───────────────────────┘  └───────────────────────────┘
```

Dependencies flow one way: `app -> messaging/media -> p2p/store -> crypto`.
`crypto` depends on nothing in the workspace. `p2p` and `store`
depend only on `crypto`. This keeps the security-critical layer
small and testable.

## Identity and trust

- Identity = hybrid signing public key + hybrid KEM public key.
- Fingerprint = `BLAKE3(signing_public || kem_public)`, hex.
- Safety number = 60 digits derived from both peers' fingerprints.
  Compare out of band. A change means re-verify before continuing.
- Peer address = iroh endpoint id (an Ed25519 public key) + direct
  addresses. An invite is an `EndpointAddr` as text / QR code.
- The app persists the full identity (secrets included, via
  `Identity::to_bytes` / `from_bytes`) in an encrypted
  `identity.bin` (ChaCha20-Poly1305, key derived from the store
  key), so the fingerprint and safety numbers are stable across
  launches and the restored identity can sign and decapsulate.
  A legacy version-1 file (public keys only) is replaced with a
  full identity on first load. The P2P node secret is derived
  from the store key, so the endpoint id — and therefore the
  invite — is stable too in local mode.
- A safety number needs both peers' identity fingerprints. A v2
  invite carries the peer's fingerprint (`aether2:<endpoint>[...]
  #<fingerprint>`), so the number is computed at add time; a v1
  invite carries only the endpoint id, so the number is
  unavailable until the fingerprint is exchanged (public identity
  exchange, checked against the v2 fingerprint when present).
  Public identities are exchanged first (`aether-public-identity-v1`)
  and fingerprint-checked before any handshake runs.

## Message flow (1:1)

1. First contact: exchange invites, then public identities
   (`aether-public-identity-v1`, fingerprint-checked). The app
   establishes a Double Ratchet session for the peer with a real
   hybrid KEM (ML-KEM-768 + X25519) + Noise IK handshake
   exchanging fresh ephemeral DH keys, signed with the hybrid
   identity; the ratchet root is HKDF-derived from the handshake
   hash + KEM secret. Sessions rekey after 100 messages or on
   demand, and a full rekey runs a fresh handshake.
2. The session is keyed by endpoint id, which is also the
   `MessagingSession` local peer id, so envelopes verify against
   the sender's endpoint id.
3. Message -> JSON envelope with a plaintext header
   (`conversation_id || sender_len || sender`) -> ratchet AEAD
   (AAD includes conversation_id + sender) -> P2P frame (length
   prefixed, max 16 MiB) -> QUIC stream to the peer.
4. A background node task owns the P2P node: it polls for incoming
   frames and serves send requests from the UI over a channel, so
   the node is never borrowed twice at once. Incoming frames are
   dispatched by `handle_incoming_frame`: `CallSignaling` JSON is
   handled first (offer / answer / ICE / hangup), then media chunk
   and file-header frames, then `handle_frame` (ratchet-decrypt,
   verify sender, persist, show a receipt when read receipts are
   on); a frame for a peer with no session establishes one first
   and retries once.
5. Peer decrypts, verifies sender, persists, shows a receipt.
6. Peer offline? Online-only P2P: the message retries briefly
   (2 minutes, status `Queued`) while both peers/app run, then
   is marked failed. No offline mailbox, store-and-forward or
   custody deposit delivers it later.
7. Files are split by the messaging layer's `FileTransfer` into
   64 KiB chunks: a JSON `file-header` frame first, then one JSON
   `Chunk` frame per chunk. The receiver spills out-of-order
   chunks to a partial file on disk at their chunk offset
   (they can arrive before the header), stream-verifies the
   BLAKE3 hash, stream-copies the file under `downloads/` and
   persists media + message records. Text and file size have
   no fixed product cap; the bounds are the transport frame
   safety bound (text) and device storage/bandwidth plus the
   in-flight disk safety budget (files). Media frames are ratchet-encrypted too: each media chunk
   is one encrypted `MediaFrame` (`aether-messaging::media`,
   media sub-key HKDF-derived from the conversation ratchet root
   / group key, AAD binds conversation + kind + seq + timestamp,
   replay window 128), so media is end-to-end encrypted on top of
   QUIC TLS, not sent in clear.

## Group flow

- A group is a conversation with N members. One shared group key
  encrypts group messages (AEAD, AAD binds the group id); the key
  is distributed to each member ratchet-encrypted under that
  member's 1:1 Double Ratchet (`MessagingSession::create_group` /
  `distribute_group_key` / `receive_group_key` /
  `encrypt_group_message` / `decrypt_group_message`). Membership
  changes rotate the key (`add_group_member` / `remove_group_member`
  bump the epoch; receivers reject messages from a stale epoch).
- This is correct for small groups and simple to reason about.
  Tested size: 10 members, plus a 50-member in-memory
  key-distribution stress test (363.6 ms).
- It does **not** scale to thousands of members. A group ratchet
  (MLS-style tree) is future work; see README.
- Group creation is wired in the app UI (Groups page: name,
  member picker, create, add/remove members, group messages).

## Call flow

1. Caller creates a WebRTC peer connection and an SDP offer (both
   real, in the app's call start path).
2. Offer is sent as a `CallSignaling::Offer` message over P2P
   (the messaging layer — no signalling server). Gathered ICE
   candidates are forwarded over P2P the same way, by a forwarder
   task fed by the peer connection.
3. Callee answers from the receive path (`handle_call_signaling`):
   creates a peer connection with audio and video tracks, sends
   `CallSignaling::Answer`, forwards its own ICE candidates, and
   moves the call to Connecting. Incoming answers and ICE
   candidates are applied to the stored peer connection; a hangup
   clears the call and the connection, and the call screen
   refreshes on incoming signalling.
4. ICE candidates are exchanged the same way.
5. Media flows directly peer to peer (Opus audio, video up to 4K).
6. No call STUN/TURN server is contacted by default; a user may
   opt in or configure their own. (Node bind in DHT mode does
   probe public Google/Cloudflare STUN once at launch for the
   reflexive dial address — disclosed in Settings and README;
   DHT off stops it.)

## Media

- Audio: Opus, 48 kHz, stereo, VoIP application.
- Video: presets 720p / 1080p / 4K30 / 4K60. The preset is a
  configuration ceiling; actual capture depends on hardware.
- Screen share: a video call with a screen-capture source instead
  of a camera source (trait in `aether-media::capture`).
- Capture backends are platform traits. The desktop capture path
  returns an error where a backend is absent; no fake frames are
  ever returned.

## Storage

- `redb` database, one file per device.
- Every value is ChaCha20-Poly1305 encrypted with a database key
  before being written; AAD is `table:key`.
- The database key is derived from a passphrase with Argon2id
  (salt persisted in `key-salt.bin`). With no passphrase, a random
  key is generated and kept in the OS keychain, with a 0600 file
  fallback that the app logs as a local-only fallback.
- The identity file and backup files use the same pattern:
  Argon2id-derived key + ChaCha20-Poly1305, versioned payloads.
- Tables: contacts, conversations, messages, groups, settings, media.
- Settings the store record does not yet carry (notifications,
  custom relay URL) are kept by the app in `app-settings.json` in
  the data directory until the record gains those fields.

## Backup

- Export writes `salt (16 bytes) || ciphertext` to a user-chosen
  file. The payload is versioned JSON: identity, settings,
  contacts, conversations, messages.
- Import validates the version, decrypts with the
  passphrase-derived key, restores every record, and saves the
  restored identity. A wrong passphrase or tampered file fails
  authentication and restores nothing.

## Android

The app packages as a real APK with no Gradle, Kotlin or Java:
[cargo-apk2](https://crates.io/crates/cargo-apk2) assembles it from
the `libaether.so` cdylib, using the hand-written manifest in
`crates/aether-app/android/AndroidManifest.xml` (package
`org.aether`, version 0.1.0, min SDK 26, target SDK 34) copied
verbatim via `manifest_override`. The full packaging guide — local
build commands, permissions, icon, and limits — is in
[`crates/aether-app/android/README.md`](crates/aether-app/android/README.md).

- Entry point: `crates/aether-app/src/android.rs` (`android_main`,
  Slint 1.19 `backend-android-activity-06` over
  `android-activity` 0.6). It resolves the data directory to the
  app's private internal data directory, installs the Slint Android
  backend, requests the runtime permissions, and then runs the same
  `main` as desktop — same store, identity, P2P node and Slint UI.
  The APK contains the actual aether app, not a separate Android
  app.
- Data directory: the internal data directory itself, published as
  `AETHER_DATA_DIR`, which the shared `resolve_data_dir` reads
  first. Nothing is stored on shared storage.
- Permissions: install-time `INTERNET`, `ACCESS_NETWORK_STATE`,
  `ACCESS_WIFI_STATE`, `FOREGROUND_SERVICE`; runtime `CAMERA`,
  `RECORD_AUDIO`, `POST_NOTIFICATIONS`, `READ_MEDIA_*` (plus
  `READ_EXTERNAL_STORAGE` capped at API 32). The runtime ones are
  requested from Rust through JNI
  (`Activity.checkSelfPermission` / `requestPermissions`, posted to
  the Java UI thread because `android_main` runs on a dedicated
  thread); the grant result is not forwarded to Rust, so the app
  re-checks before starting a call or picking media. All hardware
  features are `required="false"`: messaging works without a camera
  or microphone.
- Store key: keyring 4.2 declares an Android Keystore backend, but
  it has never been exercised by this app on a device, so the app
  does not depend on it. The guaranteed path is the encrypted-file
  fallback the app already implements — a fresh random key in
  `store-key.bin` (0600) in the app-private internal data directory
  — and the store, identity and backups stay ChaCha20-Poly1305
  encrypted under keys derived from it, exactly as on desktop.
  `android:allowBackup="false"` keeps Android auto-backup from
  copying the private files off the device.
- Assets: the sticker and GIF packs ship in the APK under `assets/`
  and are read on Android through the NDK `AssetManager`
  (`android::read_asset` / `list_asset_dir`, via `asset_bytes` /
  `asset_names`), so the sticker/GIF pickers list the 8 stickers +
  2 GIFs on a device; on desktop the same helpers read from the
  crate directory. The Android asset path is only proven by a real
  APK build / device run.
- Passphrase on Android: the Settings page has an identity
  passphrase field (set/change, current passphrase verified before
  a change, wrong passphrase is an honest error, never a silent
  re-key), and a locked store shows an unlock screen in the app
  instead of failing at startup — both feed the same
  Argon2id-wrapped store key (`key-wrap.bin`) the command-line
  prompt uses.
- mDNS advertises the device's real LAN IPv4 address
  (`advertise_addr` in `discovery.rs`: `if-addrs` interface list,
  private ranges preferred), loopback only when no LAN address
  exists, and the fallback is logged — and the node's bound UDP
  port (`advertise_port` from `Node::addr()`), so LAN peers learn
  a dialable `LAN_IP:port`; port 0 is advertised only when the
  endpoint has no IPv4 direct address yet, and that is logged.
- Not yet proven: no APK has been built or run (no NDK in this
  sandbox; the CI `android-apk` job is the first real build), the
  Android camera/mic/screen capture backend is not built yet. CI
  builds aarch64 only; armv7 is a one-line extension that has not
  been verified.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Passive eavesdropping | Hybrid KEM + Double Ratchet + QUIC/TLS |
| Active MITM | Hybrid signatures + Noise IK + safety numbers |
| Quantum computer | ML-KEM-768 + ML-DSA-65 (NIST PQC) |
| Key compromise | Double Ratchet (forward secrecy + post-compromise) |
| Metadata collection | No server, no account, no phone number |
| Device compromise | Encrypted local store (key in OS keychain, 0600 file fallback) |
| Relay compromise | Relay sees only encrypted QUIC packets |

## What is NOT in scope

- Large-group fan-out, message history sync, multi-device sync.
- Push notifications (there is no server to push from).
- Phone-number / SMS onboarding (there is no phone number).
- Moderation / abuse reporting infrastructure (there is no server).
