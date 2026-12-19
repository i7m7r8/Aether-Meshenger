# Rustdoc intra-doc link audit (2026-12-19)

Scope: every `` [`…`] `` link in doc comments across the 8 crates
(1,407 occurrences in 152 files at audit time). No solo push from
this slice; the coordinator integrates. The workflow change below
needs the signed-in browser route, like every `rust-ci.yml` edit
(the GitHub App lacks workflows permission).

## The hole

`RUSTFLAGS=-D warnings` and clippy never resolve intra-doc links —
only rustdoc does, and no CI job ran `cargo doc`. Broken links
(`rustdoc::broken_intra_doc_links`) and public docs linking to
private items (`rustdoc::private_intra_doc_links`, both warn by
default) therefore passed green, against the zero-warnings rule.

## Method

Local `cargo doc` is not a reliable verdict in this VM (shared
target-dir lock contention from parallel slices; `/tmp` tmpfs full
broke `cc` in blake3's build script). The audit therefore combined:

- A static resolver approximating rustdoc: only documented items
  count (pub items in public modules, items/members re-exported
  from private modules, public module docs — private items' and
  private modules' docs are not checked, verified standalone with
  rustdoc 1.100.1); shortcut, explicit-destination
  (`` [`X`](path) ``) and reference-definition
  (`` [`X`]: path ``) links; in-scope names from imports (including
  nested-brace `use`), local items, prelude and extern crates;
  `crate::`/`super::` paths; associated-member existence for
  crate-local and sibling-crate types; private-item targets.
  996 documented links checked, 344 private-doc links skipped.
- Standalone rustdoc probes for the semantics that decide edge
  cases: private/pub(crate)/private-module targets warn;
  `Type::default` (trait method) does not; `` [`X`]: prose `` is a
  shortcut link plus colon, not a reference definition; a public
  field link (`Type::field`) resolves, a private field warns.
- External associated targets the static pass cannot verify were
  checked by hand: `Identity::to_bytes`/`from_bytes` exist
  (`aether-crypto/src/identity.rs`), `AddrFilter::unfiltered` is
  used in live code (`aether-p2p/src/dht.rs`), `std::io::Read`.
- Bare-URL / HTML-tag scan of doc comments: every hit is inside a
  code span or a link definition; nothing for
  `rustdoc::bare_urls` / `invalid_html_tags` to flag.

## Findings: 25 warnings, all fixed in tree

Broken (11) — target exists but was not in scope, or does not
exist; fixed by qualifying with an explicit destination (display
text unchanged), except `UnifiedPush`, which is a protocol name
with no type behind it and is now plain code formatting:

- `aether-media/src/android_vp8.rs`: `platform_video_caps` →
  `crate::video_send::platform_video_caps`
- `aether-messaging/src/disappearing.rs`:
  `ConversationRecord::disappearing_timer_secs` →
  `aether_store::records::…`
- `aether-messaging/src/session.rs`: `REKEY_AFTER_MESSAGES` →
  `aether_crypto::ratchet::…` (both occurrences)
- `aether-p2p/src/discovery.rs`: `Node::addr` → `crate::node::…`
- `aether-p2p/src/dht.rs`: `Node::bind_with_dht` ×2,
  `Node::dht_status`, `Node::connect_by_id`,
  `NodeMode::WithDht` → `crate::node::…`
- `aether-push/src/lib.rs`: `UnifiedPush` de-linked
- `aether-store/src/emoji_sets.rs`: `SettingsRecord` →
  `crate::records::SettingsRecord`

Private targets in public docs (14) — de-linked to plain code
formatting (the item is real; a public doc page simply has no
page to link to):

- `aether-app/src/lib.rs`: `wrap_store_key` ×2,
  `decrypt_backup_payload`, `handle_incoming_frame`, `bind_node`,
  `answer_call_offer`, `android::export_received_file`,
  `start_call`
- `aether-media/src/pipeline.rs`: `remote_video_decode_loop`
  (module doc only; the private-field/private-fn occurrences are
  not documented and were left alone)
- `aether-media/src/vp8.rs`: `crate::video::rgba_to_i420_planes`
  (pub(crate))
- `aether-push/src/lib.rs`: `fcm` (private module) de-linked;
  `fcm::FCM_GAP` ×2 → `FCM_GAP` (the root re-export)
- `aether-store/src/smart_search.rs`: `typo_query_variants`
  (pub(crate))

One static suspect was a false positive and was left as is:
`RelayConsent::default` in `aether-p2p/src/relay_router.rs` —
`Default::default` is a trait method and resolves (verified
standalone).

After the fixes the static pass reports zero suspects other than
that false positive.

## Enforcement added

Test job in `.github/workflows/rust-ci.yml` (and the identical
`docs/rust-ci-workflow.yml` mirror), after the doctest step:

```yaml
- run: RUSTDOCFLAGS="-D warnings" cargo doc --workspace --lib --no-deps
```

`--lib` is deliberate: the desktop bin and the app lib are both
named `aether`, so documenting bins too emits an
output-filename-collision warning (cargo#6313, observed locally)
that has nothing to do with link quality; the bin is a doc-free
shim over `aether::run_app`. Renaming the bin would also close
it, but that changes the shipped artifact name — owner decision,
not taken here.

## Honest limits

- Integrated `cargo doc` over the whole workspace is not locally
  proven (lock/`/tmp` contention above); the first CI run with
  the new step is the verdict, especially for `aether-app`
  (Slint-generated items) and cfg-gated modules
  (`android_audio`/`android_camera`/`android_player` are
  Android-only, `vp8` is non-Android — a Linux doc run checks
  only one side; the static pass checked both).
- Links in private docs (344) are unchecked by rustdoc by
  default and were not rewritten; `--document-private-items`
  would surface any that are broken, but that is not a CI gate
  and would also flag every private-target link that is correct
  in context.
- The static resolver cannot see macro-generated items or
  trait-method links beyond a small whitelist; a green CI doc
  step supersedes it.
