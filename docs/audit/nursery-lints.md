# Nursery lint promotion — selective, zero warnings (2026-12-19)

Scope: workspace lint config (`Cargo.toml`), clippy 0.1.100 /
rustc 1.100.1, 52 nursery lints. No solo push from this slice;
the coordinator/integrator includes `Cargo.toml` plus the two
fixed source files in the next integrated push.

## What changed

`nursery = allow` (priority -1) stays as the group default,
and 21 nursery lints are now individually promoted to `warn`
in `[workspace.lints.clippy]`. Individual entries override
the group (group priority is -1; verified on a scratch crate:
a promoted lint fires and `-D warnings` turns it into an
error, while unpromoted nursery lints stay silent). CI runs
clippy with `-D warnings`, so each promoted lint is held at
zero from now on.

Promoted (pattern absent tree-wide, or sites fixed here):

- `as_ptr_cast_mut`, `coerce_container_to_any`,
  `debug_assert_with_mut_call`, `empty_enums`,
  `equatable_if_let`, `fallible_impl_from`,
  `iter_on_empty_collections`, `iter_on_single_items`,
  `path_buf_push_overwrite`, `read_zero_byte_vec`,
  `set_contains_or_insert`, `single_option_map`,
  `trailing_empty_array`, `transmute_undefined_repr`,
  `trivial_regex`, `uninhabited_references`,
  `unused_peekable`, `volatile_composites` — grep-verified
  absent across all crates (including Android-cfg code):
  no `dyn Any`, no empty enums, no regex at all, no
  transmute at all, no volatile access, both `peekable()`
  sites actually peek, all 7 `impl From` are infallible,
  the only `debug_assert!` has no mutating call.
- `while_float` — the only two sites
  (`human_bytes`/`human_bps` in
  `crates/aether-app/src/quic_diagnostics_app.rs`) rewritten
  to integer divisor loops; boundary tests added
  (1023/1024, 999/1000, MiB) and the extracted functions
  pass standalone `clippy-driver -W clippy::nursery
  -D warnings` plus the boundary asserts.
- `iter_with_drain` + `clear_with_drain` — the only two
  `for x in vec.drain(..)` sites
  (`crates/aether-app/src/location_trail_app.rs`
  geofence/trail `sanitised`) now iterate
  `std::mem::take(&mut …)`; remaining `drain(..n).collect()`
  partial drains do not trigger either lint (verified
  standalone with clippy-driver).

## Measured counts (real clippy runs, `-W clippy::nursery`)

Parallel slices kept the tree in flux, so counts are per
crate as each became checkable; lib+test duplicates removed.

- `aether-crypto` + `aether-push` + `aether-p2p`
  (`--all-targets`, exit 0): nursery sites were
  `too_long_first_doc_paragraph` 75, `missing_const_for_fn`
  57, `redundant_pub_crate` 4, `option_if_let_else` 4,
  `or_fun_call` 4, `significant_drop_tightening` 3,
  `redundant_clone` 3, `collection_is_never_read` 2,
  `future_not_send` 2, `use_self` 1,
  `tuple_array_conversions` 1, `branches_sharing_code` 1.
  Every other nursery lint: zero — including all 21
  promoted above.
- `aether-store` (lib, checked as a media dependency):
  `too_long_first_doc_paragraph` 11, `missing_const_for_fn`
  3, `significant_drop_tightening` 10. Promoted set: zero.
- `aether-media`, `aether-messaging`, `aether-app`: full
  counts not obtained in this slice — media/messaging were
  blocked by compile errors in parallel slices (media
  `webrtc.rs` unresolved `aether_crypto` import +
  `sframe.rs` type mismatch; messaging blocked first by
  crypto, then by store, both since fixed), and the app
  run was still in dependencies. That is exactly why only
  grep-provable lints were promoted: promoting e.g.
  `redundant_clone` or `option_if_let_else` workspace-wide
  before counting the 85k-line app crate would risk
  breaking CI, which is the opposite of zero warnings.

## Deliberately not promoted yet

- `missing_const_for_fn`, `too_long_first_doc_paragraph`:
  hundreds of sites workspace-wide, pure style/churn.
  Promote only as a dedicated mechanical pass, if ever.
- Few-site lints in counted crates, next tier once
  app/media/messaging counts exist:
  `redundant_pub_crate`, `option_if_let_else`,
  `or_fun_call`, `redundant_clone`, `use_self`,
  `tuple_array_conversions`, `branches_sharing_code`,
  `collection_is_never_read` (2 test sites in
  `aether-p2p/src/protocol.rs` where the permit vec is held
  for its drop effect), `future_not_send` (2 sites in
  `aether-p2p/src/search.rs`; fix is a `Sync` bound on the
  resolver parameter), `significant_drop_tightening`
  (13+ sites in p2p/store; lock-scope tightening, needs
  care around drop order), `suspicious_operation_groupings`
  (1 site seen in `aether-media/src/auth_signaling.rs`).
- Everything else nursery: uncounted in app/media/
  messaging, so unpromoted until counted.

## Honest limits

- Integrated workspace clippy/test was not locally proven
  in this slice (shared-target lock contention, parallel
  compile errors in store/media/crypto during the window);
  manual CI is the verdict, as with other slices. The
  promoted set was chosen so that verdict should not
  change: each lint is either pattern-absent tree-wide or
  its only sites were fixed and standalone-verified.
- Android-cfg code was grep-covered but not clippy-checked
  locally for the promoted set; CI android-check covers it.
- Pre-existing non-nursery warnings seen during counting
  (pedantic/all in p2p/store, e.g. `collapsible_if`,
  `doc_markdown`, unfulfilled expectations) are parallel
  slices in flight, not introduced here.

Push include: `Cargo.toml`,
`crates/aether-app/src/quic_diagnostics_app.rs`,
`crates/aether-app/src/location_trail_app.rs`,
`docs/audit/nursery-lints.md`, and the gap-4 note in
`docs/audit/ci-zero-warnings.md`.

## Next tier (2026-12-19, later slice)

Few-site fixes applied, promotion only where grep-provable
workspace-wide (integrated clippy still lock-blocked:
`cargo clippy -p aether-p2p` sat 230s on package-cache /
build-directory locks under parallel agents, no compiler
output — promoting an uncounted lint workspace-wide would
risk turning CI red, the opposite of zero warnings):

- `future_not_send` (2 sites, `aether-p2p/src/search.rs`):
  `search_with_resolver` / `search_by_endpoint_id_text` now
  take `&(impl EndpointIdResolver + Sync)`, so the returned
  future is `Send`. Standalone clippy-driver check of the
  pattern: no `future_not_send` warning with the bound.
  Not promoted yet: app/media/messaging async fns uncounted
  (Slint-side futures are legitimately non-Send).
- `collection_is_never_read` (2 test sites,
  `aether-p2p/src/protocol.rs`): permit vecs now assert
  their length at the cap, so the collection is read, not
  only held for its drop effect. Not promoted yet:
  uncounted in app tests.
- `suspicious_operation_groupings` (1 site seen,
  `aether-media/src/auth_signaling.rs`): replay-window bit
  tests parenthesised `(window[word] & bit) != 0`. Not
  promoted yet: similar idioms exist tree-wide and the
  exact trigger set needs a real clippy count.
- `unnecessary_self_imports`: **promoted to `warn`** —
  grep-verified no `use …::{self};` alone anywhere in the
  tree (the one `use std::io::{self, …}` carries sibling
  imports and does not trigger it). Now 22 promoted.

Still next tier, unchanged: `redundant_pub_crate`,
`option_if_let_else`, `or_fun_call`, `redundant_clone`,
`use_self`, `tuple_array_conversions`,
`branches_sharing_code`, `significant_drop_tightening` —
fix + promote once a full-workspace clippy count exists
(CI or a lock-free local run).

Push include (this slice): `Cargo.toml`,
`crates/aether-p2p/src/search.rs`,
`crates/aether-p2p/src/protocol.rs`,
`crates/aether-media/src/auth_signaling.rs`,
`docs/audit/nursery-lints.md`. Touched Rust files
rustfmt edition-2024 clean; integrated compile/test not
locally proven (lock contention above), CI is the verdict.
Device proof: none needed (lint-only + test asserts +
a `Sync` bound on an internal resolver parameter).
