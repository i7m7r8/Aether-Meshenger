# Aether-Meshenger

Truly serverless P2P messenger for Android: public Mainline DHT rendezvous
(like Jami/OpenDHT bootstrap — no server of ours), Ed25519+X25519+ML-KEM-768
identity, PQXDH + Double Ratchet messaging, WebRTC audio/video/screen-share
calls, mesh VPN (VpnService TUN, virtual IP from identity), Signal+Jami UI,
English + Bengali.

## Releases & in-app updates

Releases are published on GitHub Releases (per-ABI APKs: arm64-v8a primary).
The app checks the GitHub Releases API, downloads `aether-update.json`, and
updates in-app: it prefers a small **delta patch** (only the changed bytes,
applied to the installed APK and SHA-256 verified, so the APK signature
stays valid) and falls back to the full APK. The signing certificate is
verified against the installed app before install. Android always shows its
own install confirmation — silent install is impossible without
device-owner/root.

## Signing-key honesty note

Release APKs are currently signed with the same key as the debug builds,
whose keystore is committed (base64) in this public repository so CI builds
install over each other. **That means anyone can sign an APK that Android
accepts as an update to this app.** This was a deliberate trade-off for
seamless owner testing. Before public distribution, generate a private
release keystore, store it in GitHub Actions secrets, and sign releases
with it — note that switching keys forces every existing install to
uninstall/reinstall once (identity/data loss unless backed up).

## Build

CI: `.github/workflows/build-apk.yml` (debug, per push) and
`.github/workflows/release.yml` (release APKs + delta patches + GitHub
Release, on `v*` tags).
