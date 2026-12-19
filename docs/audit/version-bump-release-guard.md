# Version bump + release automation guard

## Gap found

The release version lived in six places nothing
cross-checked: workspace `Cargo.toml`, the Android
manifest (`versionName`/`versionCode`), `Cargo.lock`'s
workspace packages, the bundled changelog's top entry,
`docs/releases/v<version>.md`, and both READMEs. CI only
compared the git tag against the manifest, so a bump that
forgot one file shipped an APK whose in-app "What's new",
update manifest, and docs disagreed. Worse, the release
job was gated on `startsWith(github.ref, 'refs/tags/v2.')`
— a v3.0.0 tag would build the APK and silently never
publish the release, delta, or update manifest.

## What shipped

- **`tools/bump_version.py`** — one command bumps every
  source atomically (validate all, write all, roll back on
  error): `patch` / `minor` / `major` / explicit `X.Y.Z`,
  `versionCode` +1 by default (explicit `--code` must
  still increase), changelog entry and
  `docs/releases/v<version>.md` generated from matching
  `--notes-en`/`--notes-bn` bullets. It refuses
  non-increasing versions, non-increasing codes, and
  inventing release notes: `--allow-pending-notes` bumps
  versions only and the tree then fails `--check` until a
  human writes the notes.
- **`tools/version-baseline.txt`** — recorded truth
  (version + versionCode; currently 2.0.0 / 100).
  `--check` fails on any drift from it, a missing or
  Bengali-less release-notes file, EN/BN bullet-count
  drift, non-descending changelog entries, a versionCode
  at or below Kotlin's 13, or a workflow release trigger
  pinned to one major version again.
- **Guard wiring** — check 9 in
  `tools/check-feature-guard.sh`, so CI's feature-guard
  job (and `prepush_guard.py`, which runs it) enforces
  version consistency before any compile minute is spent.
- **Workflow fix** — release trigger is now
  `refs/tags/v` in both `.github/workflows/rust-ci.yml`
  and its `docs/rust-ci-workflow.yml` mirror. (The
  workflow file itself still lands via the signed-in
  browser; the App cannot push workflows.)
- **Tests** — `tools/test_bump_version.py`, 7 fixture
  tests: clean tree, each source's drift caught, missing
  Bengali notes blocked, patch/minor/major bumps update
  everything and re-pass `--check`, refusals change
  nothing, pending-notes bump fails check until written.
  The minor/major test caught a real bug in the first
  draft (inserted changelog entry lost its `&`, which
  would not compile).

## Release flow now

1. `python3 tools/bump_version.py patch --notes-en "…" --notes-bn "…"`
2. `python3 tools/prepush_guard.py` (includes version check)
3. Push; CI green; tag `v<version>` (never a version
   already released — the reuse guard refuses it);
   release job publishes APK + delta +
   `aether-update.json` + checksums.

## Release tag reuse guard

A published version is immutable. Before this slice the
publish step treated an existing release as an invitation:
`gh release view` succeeding meant
`gh release upload --clobber`, so re-tagging an old
version (or re-running a completed release job) silently
replaced the APK, delta, update manifest, and checksums
under a version users may already have installed —
breaking delta-from hashes and making "v2.0.0" mean two
different binaries.

Now, in both workflow copies:

- **Fail fast** — the feature-guard job (which every
  compile job needs) refuses a `v*` tag whose GitHub
  Release already exists, before any compile minute.
- **Defence in depth** — the publish step itself fails
  if the release exists; `--clobber` is gone entirely.
- **Guard-the-guard** — `bump_version.py --check`
  (feature-guard check 9) fails if the reuse guard is
  removed, if `--clobber` returns, or if the tag trigger
  is re-pinned (it was still `v2.*` in `on.push.tags`
  even after the release-job gate was widened — a v3 tag
  would never have started CI; now `v*`).
- **Partial-publish recovery is manual on purpose**: if
  publishing dies after `gh release create` but before
  upload completes, the guard blocks the re-run until a
  human deletes the incomplete *release* (not the tag)
  and re-runs. That deliberate step is what distinguishes
  recovery from silently rewriting a shipped version.

## Honest limits

- The baseline proves sources agree with each other, not
  that a version was never released before: reusing an old
  version number with a higher code passes locally. The
  reuse guard above catches it GitHub-side at tag time,
  before compile — but only while the workflow file on
  GitHub matches the mirror (it lands via signed-in
  browser; the App cannot push workflows).
- Notes quality is human: the guard enforces presence,
  both languages, and equal bullet counts, not accuracy.
- No version bump was performed by this slice; 2.0.0/100
  is unchanged. Device proof is the first real bump +
  tag + release publish.
