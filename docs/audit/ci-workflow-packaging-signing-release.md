# CI workflow / packaging / signing / release audit (2026-12-19)

Scope: `docs/rust-ci-workflow.yml` + `.github/workflows/rust-ci.yml`
(byte-identical mirror, 444 lines), `tools/make_delta.py`,
`tools/make_update_manifest.py`, signing keystore, APK verify chain.
No features added; build/release blockers only.

## Blockers found and fixed

1. **Write permission on every job (incl. PRs).** Top-level
   `permissions: contents: write` applied to pull_request runs too.
   Now top-level `contents: read`; only the tag-gated release job
   gets `contents: write`.
2. **Delta could ship without from-version/hash.** If the previous
   release had no readable `aether-update.json`, a smaller delta was
   kept and the manifest emitted `fromVersionCode: -1`,
   `fromSha256: ""` — an unusable delta in the update manifest.
   Workflow now drops the delta when the previous versionCode is
   unknown, requires exactly one previous arm64 APK (no silent
   `head -1` pick), and `make_update_manifest.py` refuses to emit
   a delta entry without a valid from-code + 64-hex from-sha
   (verified: no-env exit 1, with-env exit 0, no-delta exit 0).
3. **Stale APK from rust-cache.** `target/` can be cache-restored;
   the verify step finds the one APK under `target/release/apk`, so
   a stale APK would cause ambiguity failure or, worse, verification
   of the wrong file. Packaging step now `rm -rf`s that dir first.
4. **Partial publish window.** Release was `gh release create` then
   separate `gh release upload`; an upload failure left a published
   empty release that the reused-tag guard then blocks from re-run.
   Assets now go in the single `gh release create "$TAG" dist/*`.
5. **Android cfg(test) unchecked.** android-check ran plain
   `cargo check` (lib/bin only). Now `--all-targets`, matching
   clippy/test, so Android-only test code cannot break unseen.
6. **No job timeouts.** A hung job could burn the 6h default.
   Added: guard/fmt 10m, clippy/android-check 30m, test 45m,
   apk 60m, release 20m.
7. **Artifact had no checksum.** Staged APK now ships
   `AetherMesh-v<version>-arm64-v8a.apk.sha256` beside it in the
   workflow artifact (release checksums already existed).
8. **Stale header.** Claimed branch `rewrite/pure-rust` and a
   nonexistent `REPORT.md`; now states the mirror rule and why the
   workflow copy needs the web editor.

## Verified, no change needed

- Mirror byte-identical; YAML parses; `bump_version.py --check`
  OK (2.0.0/100); prepush guard `--check` exit 0.
- Signing cert pin is exact: keytool on the committed
  `debug.keystore.base64` (alias androiddebugkey, valid to 2054)
  SHA-256 `d6fbd95d…06c7` matches the workflow grep. Password
  `android` is the standard debug-keystore password, public by
  design; rotating to a private key remains the owner's deliberate
  one-time reinstall decision.
- APK verify chain: exactly-one-APK find, libaether.so +
  libc++_shared.so + classes.dex + sticker/GIF assets, zipalign,
  badging (id/version/min26/target37/arm64, not debuggable),
  apksigner cert pin. `__hash_memory` shim + DT_NEEDED checks.
- Reused-tag refusal in guard job and again in release job;
  no `--clobber` anywhere; tag must equal manifest versionName;
  versionCode floor >13 (Kotlin 1.2.1).
- Delta format AEDLT001 reconstructs byte-for-byte (signature
  stays valid); delta dropped when not smaller than full APK.

## Honest limits

- Workflow file itself can only land via signed-in web editor
  (GitHub App lacks workflows permission): after pushing the docs
  mirror, the parent must land it or the guard fails on drift.
- Actions are tag-pinned (checkout@v7, rust-cache@v2,
  upload-artifact@v7, download-artifact@v8), not SHA-pinned;
  pinning needs verified SHAs, not guessed ones.
- Real cargo-apk2 packaging (NDK r30, platform 37.2, libc++
  staging) is only proven by CI; no local NDK/cargo-apk2 here.
- `cargo install cargo-ndk/cargo-apk2` recompiles every APK run
  (slow, not a blocker).
