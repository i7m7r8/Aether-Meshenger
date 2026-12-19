# Feature tombstone guard — CI guard jobs audit (2026-12-19)

Owner rules enforced: no feature removal, no prototypes
(2026-11-30); public-DHT mailbox + re-seed helper preserved,
peer custody removed (2026-12-19). Feature work continues;
this guard is what stops a parallel slice silently deleting
a feature while adding another.

## Audit findings (before this slice)

1. **Only DHT files were guarded.** `dht-guard` checked 11
   DHT files/wiring/capabilities. Every other feature
   (whiteboard, SOS, stories, calls, backup, search, …)
   could be stubbed with wiring stripped and compile would
   still pass — deletion is invisible to fmt/clippy/test.
2. **Guard did not gate compile jobs.** Only `android-apk`
   needed `dht-guard`; fmt/clippy/test/android-check ran
   (and burned CI minutes) on a tombstoned tree.
3. **An orphan already existed.** `call_screen_geometry.rs`
   (159 lines, geometry tests) was present but never
   declared as a module — tombstoning by unwiring, already
   happened. Fixed: declared in `aether-app/src/lib.rs`
   (`#[allow(dead_code)]`, same pattern as `invite_qr`), so
   its tests run again.
4. **Capability list was partial.** Only 5 DHT ids checked;
   the other 43 `LOCAL_CAPABILITIES` ids could vanish.
5. **Java/Slint sources unguarded.** `app.slint` (11k lines),
   `strings.slint`, 16 Java glue files had no floor.
6. **No self-wiring check.** Workflow mirror drift or a
   removed `needs` would silently disarm the guard.

## What was built

- `tools/check-feature-guard.sh` — runs the DHT guard, then:
  manifest floors, tombstone/prototype marker scan
  (`tombstone stub`, `todo!()`, `unimplemented!()`, …)
  across Rust/Java/Slint, new <20-line src stub detection,
  orphan-module detection (never declared via `mod` or
  `include!`), all 48 baseline capability ids, workflow
  mirror sync + guard-job/`needs` wiring presence.
- `tools/feature-guard-manifest.tsv` — 231 files
  (all `crates/*/src/**/*.rs`, Slint UI, Java glue) with a
  line floor at 50% of the 2026-12-19 size. Growth and
  normal edits pass; stubbing or >50% gutting fails. A
  legitimate split below the floor must update the manifest
  in the same commit with the reason — that review point is
  the purpose, per the no-feature-removal rule.
- CI: job renamed `dht-guard` → `feature-guard`
  ("Feature tombstone guard"), runs
  `tools/check-feature-guard.sh`; **fmt, clippy, test and
  android-check now `needs: [feature-guard]`** (fail fast,
  no compile minutes wasted on a tombstoned tree);
  android-apk needs it plus the compile jobs as before.
  `.github/workflows/rust-ci.yml` and the
  `docs/rust-ci-workflow.yml` mirror updated identically.
  Workflow push still needs the signed-in browser (GitHub
  App lacks workflows permission) — integrator lands it
  there; until then run the script locally before pushing.

Intentional tombstones allowlisted (not resurrected):
`store_forward.rs` / `mesh_sync.rs` (peer custody, owner
removed), `mailbox_map_app.rs` (renamed `relay_map_app.rs`),
`story_dht_health_app.rs` (folded into `story_dht_app`),
`ui/main.slint` (unimported stub), `src/main.rs` shims.

## Verification

- Baseline tree: `sh tools/check-feature-guard.sh` →
  "DHT mailbox guard OK / Feature guard OK", exit 0 (~7 s
  under parallel-agent load; seconds in CI).
- Negative test on a scratch copy: whiteboard.rs stubbed,
  `whiteboard` capability removed, new 1-line module added
  → guard failed with all three classes reported
  (STUBBED/GUTTED floor 2091, TOMBSTONE MARKER, SUSPECT
  STUB, ORPHAN MODULE, CAPABILITY REMOVED), exit 1.
- Workflow YAML parses; job graph:
  feature-guard → {fmt, clippy, test, android-check} →
  android-apk → release. Mirror byte-identical.
- Integrated compile not locally proven (parallel build
  lock + rustfmt OOM under load); the only Rust change is
  the `mod call_screen_geometry;` declaration. CI verdict.

## Honest limits

- If the guard job itself is deleted from the workflow,
  CI cannot run the script to notice — self-wiring checks
  catch mirror/`needs` drift only while the job exists.
  Local pre-push run remains required.
- Line floors catch stubbing/gutting, not a same-size
  semantic rewrite that removes behaviour. Capability +
  wiring checks narrow that; tests remain the real proof.
- A determined slice can edit the manifest/script in the
  same commit — but then the deletion is explicit in the
  diff and reviewable, which is the point.
- New feature files are protected by the <20-line/orphan
  checks immediately, but only get a floor once a manifest
  row is added — add the row when creating the file.

Restore bundles for DHT files: see `dht-mailbox-guard.md`.
Push include: `tools/check-feature-guard.sh`,
`tools/feature-guard-manifest.tsv`,
`.github/workflows/rust-ci.yml` (browser),
`docs/rust-ci-workflow.yml`,
`crates/aether-app/src/lib.rs` (geometry mod), this doc.
