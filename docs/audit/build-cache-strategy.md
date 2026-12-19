# Build cache strategy (2026-12-19 disk-quota cleanup)

## What happened
Parallel slice agents each used separate `CARGO_TARGET_DIR`s plus the shared
`aether-rust/target`, which reached 22 GB (`debug/build` 18 GB across 3,496
stale hash-variant dirs from feature/flag/toolchain churn, `incremental`
3.6 GB). Local builds died with `Disk quota exceeded (os error 122)` even
though the filesystem showed free space.

## Cleanup done 2026-12-19
- Deleted finished-slice target dirs: `.aether-groupmix-target` (470 MB),
  `.aether-redb-target` (849 MB), `.aether-slice8-target` (706 MB),
  `.aether-stories-target` (368 MB), `.slint-check-target` (1.2 GB),
  `.slint-check-test` (753 MB).
- Pruned `target/debug/build` hash variants and `incremental` dirs untouched
  for >3 h (~11 GB). Cargo self-heals missing artifacts by rebuilding.
- Result: `aether-rust/target` 22 GB → 9.4 GB; filesystem used 95 GB → 91 GB
  (active builds were writing during cleanup). No source touched.
- Kept: `.aether-innov-{a,b,c}-target` and `.slint-check` (builds running).

## Rules going forward
1. **One shared target dir.** Slice agents must not create per-slice
   `CARGO_TARGET_DIR`s; queue on the shared lock or run `rustc --test`
   standalone for pure modules. Separate dirs multiply deps (each ~0.4-3.8 GB)
   and caused the quota death.
2. **Commit + push early, build manually.** Owner directive 2026-12-19:
   push slices promptly and trigger CI manually instead of burning local
   quota on full workspace builds. CI is the authoritative verdict.
3. **Prune weekly / on quota error:**
   `find target/debug/build -mindepth 2 -maxdepth 2 -type d -mmin +180 -exec rm -rf {} +`
   and delete any `.aether-*-target` whose slice has finished.
4. **Shrink artifacts:** consider `profile.dev.debug = "line-tables-only"`
   (full debuginfo is the bulk of each variant) and
   `CARGO_INCREMENTAL=0` for one-shot check/test runs.
5. **sccache** (not installed) would dedupe across target dirs if parallel
   local builds ever become necessary again; until then rule 1 is enough.
6. Registry cache (`~/.cargo/registry`, 2.1 GB) is shared and kept.
