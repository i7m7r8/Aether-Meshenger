# README feature accuracy audit (EN + BN)

Date: 2026-12-19. Scope: `README.md` claims vs the tree;
added `README.bn.md` (full Bengali mirror, same structure and
claims, cross-linked both ways). No solo push — integrator
includes `README.md`, `README.bn.md`, this doc.

## Stale claims found and fixed

| Old claim | Reality in tree | Fix |
|---|---|---|
| "no Java" (×3) | 16 Java glue files under `crates/aether-app/android/java/` (VPN/call/notification services, biometric, TalkBack, MediaCodec transcoder, FileProvider) | "Rust core/UI, no Kotlin/Gradle; minimal Java glue where Android requires it", listed |
| "online-only, no offline mailbox or store-and-forward" | Public-DHT BEP44 mailbox for messages/media/stories/SOS/group/channel/rotation, storage-check re-seed helper | Offline-delivery section with honest limits (~1 KB/record, best-effort retention, no 100% guarantee) |
| "Pkarr/DNS lookup is not built" | `aether-p2p/src/dht.rs` pkarr + mainline BEP5/BEP44 rendezvous | DHT rendezvous described up front |
| "camera/mic/screen capture backend is not built yet" | `aether-media` android_camera/audio/vp8/capture, screen share | Calls/media section |
| "versioned JSON payload" backup | Streaming encrypted backup v4, media-inclusive, legacy v1–v3 import | Backup line corrected |
| "No username" | Optional `name.42` DHT username | "identity is the key; optional username" |
| Feature list frozen at early slices | 74 advertised capabilities (`tools/capability-baseline.txt`), 861 EN/BN strings, 139 audit docs | Full implemented-features section: messaging, calls/media, devices/backup/updates, UI/accessibility |
| "CI builds release APK on every push" (unqualified) | No pure-Rust APK delivered yet; two-phone test owed | Honest-status banner at top; CI job described as build step, debug-key signing disclosed |
| Store-key fallback described as Android norm | Keychain/Android Keystore primary | Corrected wording |

## Verification

- Grep of both READMEs for the stale phrases above: 0 hits.
- Counts measured in tree: 16 Java files, 861 `bn ?` string rows,
  139 `docs/audit/*.md`, capability baseline present.
- Package/version/SDK/NDK numbers copied from
  `AndroidManifest.xml` / workflow mirror (2.0.0, min 26,
  target 37, NDK 30.0.16248370).
- No compile impact (docs only); feature guard unaffected
  (README not in manifest). Integrator push include above.

## Honest limits kept in both languages

Not independently audited crypto; DHT mailbox best-effort;
hard-CGNAT may need relay; group calls bandwidth-limited;
TalkBack device run owed; no pure-Rust APK delivered yet;
debug signing key rotation is a one-time reinstall decision.
