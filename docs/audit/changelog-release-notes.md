# Changelog / release notes (EN + BN)

## Gap found

Release notes were English-only and mostly absent: the update
manifest had a single `changelog` string, `docs/releases/` did not
exist (so CI generated empty notes and GitHub auto-generated the
release body), and the installed build showed no notes at all —
"What's new" only appeared when an update was available.

## What shipped

- **Bundled notes** (`crates/aether-app/src/changelog_app.rs`):
  versioned EN + BN bullet entries compiled into the app.
  Settings → Updates always shows "What's new in this version"
  offline, in the UI language. Tests refuse a build whose own
  version has no entry, an entry with a missing/untranslated side,
  or EN/BN bullet-count drift — a release cannot ship without
  both languages.
- **Bilingual manifest**: `aether-update.json` gains `changelogBn`
  (serde-default, so pre-bilingual manifests still parse and fall
  back to English). `UpdateManifest::changelog_for(bn)` picks the
  side; the app carries both into `UpdateState::Available`.
- **Instant language repaint**: the Updates card holds EN and BN
  properties for both the available-update notes and the bundled
  current-version notes, and Slint picks by `language` — switching
  EN/BN repaints the notes with no re-render or re-check.
- **Release file**: `docs/releases/v2.0.0.md` is the bilingual
  source CI already pointed at. English first, then a line with
  only `<!-- bn -->`, then Bengali. It is the GitHub release body
  as-is; `tools/make_update_manifest.py` splits it into
  `changelog` / `changelogBn`. A file without the marker stays
  English-only (backward compatible).

## Release checklist addition

Each release: run `tools/bump_version.py patch|minor|major`
with matching `--notes-en`/`--notes-bn` bullets — it updates
every version source, the `RELEASE_NOTES` entry, and
`docs/releases/v<version>.md` atomically, and the feature
guard's version check fails CI on any drift (see
`version-bump-release-guard.md`).

## Honest limits

- Only 2.0.0 is bundled; older Kotlin releases have no in-app
  notes (their history lives in the old repository's releases).
- Notes are plain bullet text, no markdown rendering in-app.
- Device proof owed: BN Settings → Updates shows Bengali bundled
  notes at 360px, language switch repaints both note blocks, and
  an available update with `changelogBn` shows Bengali while an
  old manifest without it falls back to English.
