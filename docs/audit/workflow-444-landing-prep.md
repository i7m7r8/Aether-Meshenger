# Workflow 444 landing preparation (2026-12-19)

Build-fix only. No feature added, no solo push from this slice.

## Verified local state

- `docs/rust-ci-workflow.yml` and `.github/workflows/rust-ci.yml`
  are **byte-identical**: 444 lines, 23,538 bytes.
- sha256 (both):
  `cf2202ef1e956b5c732204a454c681fc8e070d0110e94e7fd04146fe2c3c10ab`
- git blob sha (both, landing verification target):
  `7da82ad5ea7955d7543a7b144e1bc26197049574`
- YAML parses; 7 jobs (feature-guard, fmt, clippy, test,
  android-check, android-apk, release); top-level
  `permissions: contents: read`, only release job
  `contents: write`; timeouts guard/fmt 10m, clippy/android-check
  30m, test 45m, apk 60m, release 20m.
- All 33 `run:` blocks pass `bash -n` (GH expressions stubbed).
- No `--clobber`; javac `-Xlint:all -Werror` step present
  (line 173); android-check `--all-targets` (line 180);
  staged APK `.sha256` (line 350).
- Guard mirror check is `tools/check-feature-guard.sh:218`
  (`cmp -s .github/workflows/rust-ci.yml docs/rust-ci-workflow.yml`).
- `tools/prepush_guard.py --check` at prep time: exit 1 **only**
  from 8 safe manifest RAISE drifts (parallel messaging/p2p audit
  slices grew files); capabilities 78/78 and strings 900/900
  clean. Integrator's normal `--write` run absorbs the raises;
  nothing workflow-related is blocked.

## Branch state this lands on

- Branch `main`: docs mirror and live workflow both 416 lines /
  22,341 bytes / blob `6bf227bb156039df1e87f18e9684558ac50fe900`
  (docs push `91861ab`, web-editor landing `69feb87` + `6ff73a5`).
- Local 444 is net +28 lines / +1,197 bytes over branch 416:
  javac zero-warnings step, least-privilege permissions, job
  timeouts, delta-poison guards, stale-APK clean, single-command
  release create, android-check `--all-targets`, artifact
  checksum, header fix. Detail:
  `docs/audit/ci-workflow-packaging-signing-release.md`.

## Landing sequence (integrator + browser, same round)

1. Integrator: run `python3 tools/prepush_guard.py` (write mode,
   absorb manifest raises), freeze, snapshot-push including
   `docs/rust-ci-workflow.yml`, `tools/make_update_manifest.py`,
   `docs/audit/ci-workflow-packaging-signing-release.md`, and this
   file. Snapshot push **cannot** include
   `.github/workflows/rust-ci.yml` (GitHub App lacks workflows
   permission) — do not try.
2. That push's CI will fail feature-guard on mirror drift only
   (expected, same as CI #188 pattern) until step 3 lands. Do not
   push docs 444 long before the browser landing is ready.
3. Browser (signed-in web editor): replace
   `.github/workflows/rust-ci.yml` on `main` with an exact copy of
   branch `docs/rust-ci-workflow.yml`. Verify both files show
   **444 lines / 23,538 bytes / blob
   `7da82ad5ea7955d7543a7b144e1bc26197049574`**. If a parallel
   slice edited the workflow after this prep, recompute
   lines/bytes/blob from the pushed docs mirror instead of
   trusting these numbers.
4. Next CI run: guard mirror check passes; read full raw logs of
   any failed job via browser and fix exact errors.

## Honest limits

- Landing itself needs the parent agent's browser route; this
  slice cannot operate the live browser or snapshot-push.
- Actions remain tag-pinned, not SHA-pinned (no guessed SHAs).
- Real cargo-apk2/NDK packaging is CI-provable only.
