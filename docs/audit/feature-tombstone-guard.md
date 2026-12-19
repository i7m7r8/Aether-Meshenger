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
  (Superseded below: the guard now fails on unmanifested
  files and the row is added by tool, not by hand.)

## Manifest auto-update tooling (2026-12-19, follow-up)

Gap: the manifest was hand-maintained. Within minutes of
landing, three new feature files (`clipboard_app.rs`,
`search_history_app.rs`, `transcode_progress_app.rs`) had
no row — unprotected — and grown files kept stale floors.

- `tools/update_feature_guard_manifest.py` — dry-run by
  default, `--check` for CI-style drift detection,
  `--write` to apply. Safe changes only: ADD a new
  in-scope file (Rust/Slint/Java, >= 20 lines, no
  tombstone marker) at floor = lines/2; RAISE a floor
  back to lines/2 once it goes stale (below 40% of the
  current size — ratchet up only, no churn on small
  edits). Line counts match the guard's `wc -l`.
- It never lowers or removes silently. Below-floor,
  missing, stub or marker files are BLOCKED and
  `--write` refuses the whole run (all-or-nothing, so a
  manifest is never partially blessed). A legitimate
  split/removal uses per-file `--allow-lower=PATH` /
  `--allow-remove=PATH` with a mandatory `--reason`,
  recorded as a dated `manifest-update` comment in the
  manifest header — the deletion stays explicit and
  reviewable in the diff. Stub/marker files cannot be
  overridden at all; allowlisting remains a manual
  guard-script edit.
- Atomic rewrite; aborts if the manifest changed under
  it (parallel slices share the tree). `--json` report
  for integrators. Exit 0 clean/written, 1 drift or
  blocked, 2 usage/parse error.
- Guard check 2b: every in-scope file must have a
  manifest row, else CI fails naming the tool command —
  a new feature can no longer land unprotected.
- `tools/test_update_feature_guard_manifest.py` — 10
  fixture tests (add/raise/idempotent, no-churn growth,
  allowlist, below-floor all-or-nothing refusal,
  missing/stub/marker blocked, override needs reason,
  lower/remove record the reason, malformed manifest),
  all passing 2026-12-19.
- First real run: +3 rows (clipboard 166,
  search_history 221, transcode_progress 123), 2 stale
  floors raised (`relay_tree.rs` 269->345,
  `call_history.rs` 209->321); manifest now 234 rows.
  The guard then correctly flagged
  `transcode_progress_app.rs` as an orphan module — the
  parallel transcode slice had created the file before
  wiring it. Once that slice wired it, the full guard
  passed on the live tree ("DHT mailbox guard OK /
  Feature guard OK", exit 0) and the tool reported
  clean (234 rows, 0 actions, 0 blocked).

Honest limit: the tool trusts line counts and markers,
same as the guard — it makes manifest upkeep mechanical
and deletions explicit, it does not prove a feature
works. Capability-id baseline in the guard script is
still hand-extended when a slice adds an id.
(Superseded below: baseline file + tool, guard checks
both directions.)

Restore bundles for DHT files: see `dht-mailbox-guard.md`.
Push include: `tools/check-feature-guard.sh`,
`tools/feature-guard-manifest.tsv`,
`tools/update_feature_guard_manifest.py`,
`tools/test_update_feature_guard_manifest.py`,
`.github/workflows/rust-ci.yml` (browser),
`docs/rust-ci-workflow.yml`,
`crates/aether-app/src/lib.rs` (geometry mod), this doc.

## Capability baseline auto-guard tooling (2026-12-19, follow-up)

Gap: the capability baseline was a hand-maintained id
list inside the guard script, and it was already behind:
`answered_elsewhere_sync` and `whiteboard_z_order` were
advertised in `LOCAL_CAPABILITIES` with no baseline row
(unprotected against later removal), and the guard only
grepped each id anywhere in `capabilities.rs` — a mention
in a comment or test would have masked a removal from
the array.

- `tools/capability-baseline.txt` — every advertised id,
  one per line, sorted, seeded from the old in-script
  list. First tool run added the 3 missing rows
  (`answered_elsewhere_sync`, `sframe_authorship`,
  `whiteboard_z_order`); parallel slices have since grown
  it to 52 ids in step with the array.
- `tools/update_capability_baseline.py` — same contract
  as the manifest tool: dry-run default, `--check`,
  `--write`; safe change is ADD only. A baseline id
  missing from the array, a duplicate/malformed id, or an
  empty array is BLOCKED and `--write` refuses the whole
  run (all-or-nothing; a rename cannot slip through as
  add + silent remove). Legitimate retirement uses
  `--allow-remove=ID` with a mandatory `--reason`,
  recorded as a dated `baseline-update` comment in the
  header. The array is parsed strictly (string literals,
  commas, comments only) — non-literal content is a parse
  error, never a guess; quoted ids inside comments are
  not advertised. Atomic rewrite, aborts if the baseline
  changed under it, `--json` report, exit 0/1/2 as the
  manifest tool.
- Guard check 6 rewritten: ids are extracted from the
  `LOCAL_CAPABILITIES` array itself (comments stripped),
  compared against the baseline in **both** directions —
  `CAPABILITY REMOVED` for a baseline id gone from the
  array, `UNBASELINED CAPABILITY` (naming the tool
  command) for an advertised id with no row, plus
  duplicate/malformed/empty checks. A new feature can no
  longer land de-advertised or unprotected.
- `tools/test_update_capability_baseline.py` — 12 fixture
  tests (add/idempotent, comment id not advertised,
  removed/rename/duplicate/malformed/empty blocked,
  non-literal array and malformed baseline parse errors,
  override needs reason, remove recorded, still-advertised
  and unknown overrides blocked), all passing 2026-12-19.

Verification: live tree guard passes ("DHT mailbox guard
OK / Feature guard OK", exit 0) with 52 local = 52
baseline; negative test on a scratch copy (whiteboard
removed from the array leaving only a comment mention,
duplicate `view_once`, new unbaselined id) failed with
all three classes reported, exit 1. No workflow change
needed — the existing feature-guard job runs the script,
which now reads the baseline file. No Rust change.

Honest limit: the baseline proves an id stays advertised,
not that the feature behind it still works — same class
of limit as the manifest floors. A slice can still edit
baseline + array together, but then the removal is
explicit in the diff and reviewable, which is the point.

Push include: `tools/capability-baseline.txt`,
`tools/update_capability_baseline.py`,
`tools/test_update_capability_baseline.py`,
`tools/check-feature-guard.sh`, this doc.

## EN/BN string baseline (2026-12-19)

Gap: the guard protected feature files and capability
ids, but nothing protected the 820 EN/BN string keys in
`crates/aether-app/ui/strings.slint`. A slice could drop
a label, blank a Bengali value, or copy-paste English
into the BN side and compile would still pass (or fail
only at a use site, with no hint a translation was
lost). First strict parse also found a live bug:
`clipboard-honesty-note` and `bearer-clipboard-note`
contained unescaped quotes inside both values, which
would have failed the Slint compile — fixed by escaping.

- `tools/string-baseline.txt` — every declared key, one
  per line, sorted (820 keys at landing).
- `tools/update_string_baseline.py` — same contract as
  the manifest/capability tools: dry-run default,
  `--check`, `--write`; safe change is ADD only. A
  baseline key missing from strings.slint is BLOCKED
  and `--write` refuses the whole run (all-or-nothing);
  legitimate retirement uses `--allow-remove=KEY` with
  a mandatory `--reason`, recorded as a dated
  `baseline-update` comment in the header.
- Translation completeness is blocked, not overridable:
  duplicate key, empty EN/BN, EN == BN (except the
  `IDENTICAL_OK` proper nouns `gif-label`/`stun-google`),
  BN with no Bengali-script character, EN containing
  Bengali (swapped sides), placeholder (`{`/`}`/`%`)
  count mismatch, `S.<key>` used in another ui/*.slint
  but undefined, and the empty/tombstone shape.
- `strings.slint` is parsed strictly line by line
  (blank/comment/frame lines and one-line
  `bn ? "…" : "…"` rows only); anything else — multiline
  value, computed expression, unescaped quote — is a
  parse error naming the line, never a guess.
- Guard check 7 runs the tool with `--check` (single
  source of truth, read-only) and fails closed if
  python3 is unavailable. Workflow check renumbered 8;
  no workflow change needed — the existing
  feature-guard job runs the script.
- `tools/test_update_string_baseline.py` — 20 fixture
  tests (add/idempotent, identical proper noun, escaped
  quotes, used+frame keys; removed/duplicate/empty/
  untranslated/no-Bengali/swapped/placeholder/
  used-undefined/empty-source blocked; unescaped-quote,
  computed-value and malformed-baseline parse errors;
  override needs reason, remove recorded,
  still-declared and unknown overrides blocked), all
  passing 2026-12-19.

Verification: live tree guard passes ("DHT mailbox
guard OK / strings: 820 local, 820 baseline, 0 action(s),
0 blocked — clean / Feature guard OK", exit 0);
negative test on a scratch copy (chats row deleted,
settings BN replaced with English, unbaselined
brand-new-key added) failed with all three classes
reported, exit 1. No Rust change; the only strings.slint
change is the two quote escapes.

Honest limit: the baseline proves a key stays declared
with a non-empty, script-correct, placeholder-matching
BN value — not that the Bengali is good, nor that the
label is still wired to a visible control (30 keys are
currently defined-but-unused in ui/*.slint, some
deliberately for Rust-side/status use; deleting their
use sites is a wiring change the manifest floors only
partially see). Editing baseline + strings together
still works, but then the removal is explicit in the
diff and reviewable, which is the point.

Push include: `tools/string-baseline.txt`,
`tools/update_string_baseline.py`,
`tools/test_update_string_baseline.py`,
`tools/check-feature-guard.sh`,
`crates/aether-app/ui/strings.slint` (quote escapes),
this doc.

## Prepush drift automation (2026-12-19)

Gap: baseline drift (new capability id / string key /
source file from a parallel slice, baseline row forgotten)
kept failing CI's feature-guard job — e.g.
`whiteboard_rotation` unbaselined — because the integrator
had to remember three separate `--write` commands before
every snapshot push.

`tools/prepush_guard.py` is now the single pre-push step:
runs all three update tools with `--write` (safe adds /
floor raises only; it never passes `--allow-remove` /
`--allow-lower`, so a vanished entry stays BLOCKED for a
human decision with a recorded `--reason`), repeats until
a full pass changes nothing (parallel slices mutate the
shared tree; max 5 passes), then runs
`tools/check-feature-guard.sh` — the exact CI gate — and
prints the baseline files that changed so they land in the
push chunk. If the guard fails but a fresh write pass
changes a baseline (a parallel slice landed drift between
the passes and the guard — seen live: clean 72/72, then
2 new capability ids), it re-runs the guard; a failure
with no fresh drift is real and stands. `--check` verifies without writing; `--json`
for tooling. The guard's failure banner now points here.

Tests: `tools/test_prepush_guard.py` 5/5 (drift fix +
push-include report, check writes nothing, blocked never
auto-blessed and guard skipped, guard failure fails
prepush, JSON report). Live run 2026-12-19 fixed real
drift (`unread_reminder_sync` capability, manifest add +
2 floor raises) across 3 passes, then correctly refused
the push: a parallel slice's `unread_reminder_app.rs` was
mid-flight and not yet declared as a module (orphan) —
exactly the failure this step exists to catch before CI.

Push include: `tools/prepush_guard.py`,
`tools/test_prepush_guard.py`, `tools/check-feature-guard.sh`
(banner), the updated baselines it reports, this doc.

## Integrator docs audit (2026-12-19, follow-up)

The full integrator round (collect slices -> fmt ->
prepush guard -> honest local compile -> whole-crate
chunk push -> browser workflow landing -> head/CI raw
log -> release APK) is now one runbook:
`docs/audit/prepush-integrator.md`. That audit also
fixed two prepush report bugs: `--check` claiming a
parallel slice's baseline edit as its own "update", and
update-tool parse errors (exit 2) being reported as a
possible feature removal. Tests 7/7.
