# aether-crypto — latest deps + zero warnings audit (2026-12-19)

Scope: `crates/aether-crypto` (11 files, 4,846 lines), direct dependencies,
warning surface. No solo push — integrator commits/pushes with the round.

## Latest deps: verified against crates.io max_stable_version

Queried crates.io live on 2026-12-19; every direct dependency's
`Cargo.lock` pin equals the current max stable release. Zero bumps needed,
zero backdated pieces in this crate:

| dep | requirement | locked | crates.io max stable |
|---|---|---|---|
| thiserror | workspace `2.0` | 2.0.21 | 2.0.21 |
| serde | workspace `1.0` derive | 1.0.230 | 1.0.230 |
| rand | workspace `0.10` | 0.10.5 | 0.10.5 |
| zeroize | workspace `1.9` | 1.9.2 | 1.9.2 |
| blake3 | workspace `1.8` | 1.8.9 | 1.8.9 |
| sha2 | workspace `0.11` | 0.11.3 | 0.11.3 |
| hkdf | workspace `0.13` | 0.13.0 | 0.13.0 |
| chacha20poly1305 | workspace `0.11` | 0.11.0 | 0.11.0 |
| x25519-dalek | workspace `3` getrandom/static_secrets/zeroize | 3.0.0 | 3.0.0 |
| ed25519-dalek | workspace `3` rand_core/zeroize | 3.0.0 | 3.0.0 |
| ml-kem | workspace `0.3` getrandom/zeroize | 0.3.8 | 0.3.8 |
| ml-dsa | workspace `0.1` zeroize | 0.1.3 | 0.1.3 |
| keyring | crate-local `4` | 4.2.0 | 4.2.0 |
| argon2 | crate-local `0.6` | 0.6.0 | 0.6.0 |

Notes:

- Edition 2024, rust-version 1.100, workspace lints inherited
  (`unsafe_code = warn`, clippy all + pedantic warn, promoted nursery
  lints warn; CI `-D warnings` makes all of it error).
- `keyring`/`argon2` are the only crate-local pins (not workspace);
  both still resolve to max stable. Moving them to
  `[workspace.dependencies]` is cosmetic; left untouched to avoid
  colliding with parallel root-manifest edits.
- Duplicate transitive versions in this crate's tree: only `syn`
  2.0.119 + 3.0.10 (proc-macro, via curve25519-dalek-derive and
  zbus/serde_derive) — build-time only, no shipped-code duplication.
  The aead/digest/thiserror/getrandom duplicates elsewhere in
  `Cargo.lock` do not enter this crate's tree.
- Every direct dependency is actually used (grep-verified per crate
  name across `src/`); no unused-dependency warning surface.
- Argon2id params `m=19456 KiB, t=2, p=1` (OWASP minimum profile),
  version 0x13 — current, not legacy.

## Zero warnings: static surface clean

- `rustfmt --edition 2024 --check` on all 11 source files: clean.
- No `#[allow(...)]` anywhere in the crate (suppressions are
  `#[expect]` per the allow-to-expect round), no `unsafe`, no
  `TODO`/`FIXME`, no `#[deprecated]` use, no `OsRng`/`thread_rng`
  (rand 0.10 `SysRng` era), no chacha20poly1305 `from_slice`.
- Ed25519 verification is `verify_strict` (`sig.rs:238`), matching
  the verify-strict audit.
- Run #79's 7 errors (unused `Zeroize` imports, `SecretKey` zeroize /
  type mismatches in `kem.rs`) are not present in this tree; the
  freeze-push integrator verified `cargo check -p aether-crypto`
  with `-D warnings` passing at push time.

## Honest limit

Integrated clippy/test was **not locally re-proven in this slice**:
`cargo clippy -p aether-crypto --all-targets` with `-D warnings`
blocked on the shared build-directory lock for the full 230 s and
110 s attempts (parallel agents), producing no compiler output.
The verdict is the integrator's integrated fmt/clippy `-D warnings`/
workspace test + manual CI run. Device proof is unchanged from the
crypto slices: two-phone identity/ratchet/noise behaviour.
