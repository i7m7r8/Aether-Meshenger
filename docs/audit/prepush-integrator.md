# Prepush guard + integrator docs audit (2026-12-19)

Scope: the path from "parallel slices landed in the shared
tree" to "CI green + signed release APK in the owner's
hands". Feature work does not stop for CI; this runbook is
what the integrator runs every round, immediately, in
parallel with the slices.

## Audit findings

1. **No single integrator doc existed.** The rules were
   scattered across slice reports: prepush baselines in
   `feature-tombstone-guard.md`, chunk-push lessons in
   chat, workflow-landing limits in packaging docs, CI
   commands in the workflow file itself. An integrator
   had to already know all of it.
2. **README integrator facts were stale.** Quick start
   said "Rust 1.80+" (tree is pinned Rust 1.100.1,
   edition 2024, resolver 3), `cargo test --workspace`
   without `--all-targets`/doctests/rustdoc (CI runs all
   three), no prepush guard step at all, "CI builds the
   aarch64 debug APK" as artifact `aether-android-apk`
   (CI builds a **release** APK, artifact
   `AetherMesh-rust-arm64-apk`), and a project tree with
   resolver 2, no `aether-push`/`aether-desktop`, and
   `.github/workflows/ci.yml`. All fixed in README.
3. **`prepush_guard.py --check` misreported parallel
   edits.** Live audit run: baselines clean
   (manifest 246 rows, capabilities 74/74, strings
   861/861), guard passed, but the report printed
   `PUSH INCLUDE (baselines updated):
   tools/string-baseline.txt` in check-only mode — a
   parallel slice had edited that baseline while the
   slow guard ran, and `--check` writes nothing. Fixed:
   check mode now prints `BASELINES CHANGED DURING
   CHECK (parallel slice? re-run to verify)`.
4. **Tool parse errors cried "feature removal".** Any
   nonzero update-tool exit was classified BLOCKED, so a
   strings.slint parse error (exit 2) produced the
   "possible feature removal" banner. Fixed:
   `classify()` splits exit 1 (drift/BLOCKED) from any
   other nonzero (tooling error, exit 2, message says
   explicitly it is not removal evidence). Missing
   update tools / missing guard script are exit 2 too,
   and `--json` now reports `blocked`/`errors` and stays
   machine-readable on the missing-tool path.
5. **Workflow header comments are stale** (comment-only,
   no behaviour): `.github/workflows/rust-ci.yml` and
   its mirror still say "place at … on branch
   rewrite/pure-rust" and reference a `REPORT.md` that
   does not exist in the tree. Fixing them needs the
   signed-in browser landing (below), so it is recorded
   here rather than edited into a mirror/branch drift.
   Triggers still listing `rewrite/pure-rust` beside
   `main` are harmless.

## The integrator round (every round, immediately)

1. **Collect the round.** Every finished slice reports
   its push-include list. Check no fresh tombstone
   landed (DHT mailbox files especially) before anything
   else; restore from the bundles in
   `dht-mailbox-guard.md` if one did.
2. **Format.** `cargo fmt --all` (edition 2024). A fmt
   diff in a parallel slice's file is part of the round,
   not a reason to split the push.
3. **Prepush guard.** `python3 tools/prepush_guard.py`
   - Runs the three baseline tools with `--write` (safe
     adds / floor raises only; never
     `--allow-remove`/`--allow-lower`), repeats until
     stable, then runs `tools/check-feature-guard.sh`,
     the exact CI gate.
   - `PUSH INCLUDE (baselines updated): …` — those files
     **must** be in the push chunk; a fixed baseline
     left unpushed still fails CI.
   - Exit 1 BLOCKED: a baseline entry vanished or a
     value is invalid. Restore the feature, or retire it
     explicitly with the tool's
     `--allow-remove`/`--allow-lower` + `--reason`.
     Never edit a baseline by hand to go green.
   - Exit 2: tooling/parse error. Fix the named input;
     it is not evidence of a removal.
   - `--check` verifies without writing (CI-style);
     `BASELINES CHANGED DURING CHECK` means re-run —
     the tree moved under the guard.
4. **Local compile, honestly.** If the shared build lock
   is free: clippy `--workspace --all-targets
   -D warnings`, test `--all-targets` + `--doc`,
   rustdoc `-D warnings`, all with
   `SLINT_COMPILER_DENY_WARNINGS=1` (exact commands in
   README Quick start). A lock timeout is **not** a
   pass and not a failure — say "not locally proven, CI
   is the verdict" and push; do not stall the round.
5. **Push whole crates, one chunk each.** Snapshot push
   cannot delete files, so a partial chunk mixes stale
   branch files with new ones (the run #79/#93 lesson:
   local tree correct, CI red). Each chunk carries the
   crate's whole `src/` (plus `ui/`, `android/java/`
   for aether-app), its `Cargo.toml`, the workspace
   `Cargo.toml` + `Cargo.lock`, and the round's
   `tools/` baselines + audit docs. If `lib.rs` is
   pushed, every module it declares is in the same
   chunk. Split only when a chunk exceeds the push size
   limit, and then along crate boundaries first.
   Binaries do not snapshot-push (UTF-8 only): launcher/
   sticker/GIF assets travel base64 +
   `tools/decode-assets.sh`; unchanged binaries keep
   their branch copies.
6. **Workflow changes go through the browser.** The
   GitHub App cannot push `.github/workflows/*`.
   `docs/rust-ci-workflow.yml` is the byte-identical
   mirror (guard check 8 enforces it locally); land the
   same bytes into `.github/workflows/rust-ci.yml` via
   the signed-in browser, then verify commit SHA +
   guard-job/`needs` wiring on the branch. Pushing the
   mirror without landing the workflow turns CI's guard
   red on mirror drift — land both, same round.
7. **Verify head, then CI.** Confirm the branch head
   SHA after the push. Watch the Rust CI run for that
   exact head; report its conclusion promptly —
   cancelled-by-next-push is neither pass nor fail.
   On failure, read the **full raw log** of the failed
   jobs in the signed-in browser (job-log API needs
   admin; unauthenticated REST is rate-limited), fix
   the root errors, and push again immediately. Guard
   failure = step 3 was skipped or the tree moved;
   fmt failure = step 2; compile failure in one crate
   with a clean local tree = suspect a stale chunk mix
   (step 5) before suspecting the code.
8. **Green means APK.** Download the
   `AetherMesh-rust-arm64-apk` artifact, verify file
   name/size/SHA-256, and deliver the signed **release**
   APK file itself to the owner (never debug, never
   link-only). CI green is still not "fixed" — the
   owner's two-phone test is the verdict. Tagging
   `v2.*` (GitHub Release + delta + update manifest) is
   a deliberate release decision, not part of a round.

## Verification (this audit)

- `tools/test_prepush_guard.py`: **7/7 pass** (previous
  5 + parse-error-is-tooling + check-mode parallel
  change wording).
- Live `python3 tools/prepush_guard.py --check` on the
  shared tree: baselines clean (manifest 246,
  capabilities 74/74, strings 861/861 at that moment —
  counts move as slices land), DHT + feature guard
  pass, exit 0; it also reproduced finding 3 live,
  which is how the wording bug was caught.
- README commands now match the workflow jobs
  (fmt/clippy/test/doc) and the pinned toolchain.

## Honest limits

- This runbook does not make a push correct: the guard
  proves no guarded feature was stubbed/de-advertised,
  not that features work. Compile/test/Android/APK and
  the two-phone test remain the proof chain.
- Parallel slices mutate the tree during every step;
  the guard's retry passes and the changed-during-check
  report narrow the race, they do not close it. The
  final arbiter is CI on the verified head SHA.
- Workflow header staleness (finding 5) and README
  "Honest limits" product claims were not rewritten
  here beyond integrator facts; they need their own
  verified pass, not a docs guess.

Push include: `tools/prepush_guard.py`,
`tools/test_prepush_guard.py`, `README.md`,
`docs/audit/prepush-integrator.md`,
`docs/audit/feature-tombstone-guard.md` (follow-up
pointer).
