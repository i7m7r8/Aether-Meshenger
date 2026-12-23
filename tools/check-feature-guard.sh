#!/bin/sh
# Feature tombstone guard (all features, not just DHT).
#
# Owner rules this enforces mechanically:
#   - "Make all feature 100% production grade. There must not
#     any prototype. Dont remove any feature" (2026-11-30).
#   - Public-DHT mailbox + re-seed helper preserved
#     (2026-12-19; see tools/check-dht-mailbox-guard.sh).
#
# Why: parallel slices repeatedly replaced feature files with
# 5-line tombstone stubs and stripped wiring/capabilities.
# Compile can still pass if the wiring is removed too, so
# fmt/clippy/test alone cannot catch a feature deletion.
# This guard fails CI before any compile job if:
#   1. the DHT mailbox guard fails;
#   2. any file in tools/feature-guard-manifest.tsv is missing
#      or below its line floor (stubbed or >50% gutted), or an
#      in-scope feature file has no manifest row at all (run
#      tools/update_feature_guard_manifest.py --write);
#   3. a tombstone/stub marker appears in any Rust/Java/Slint
#      source outside the intentional-tombstone allowlist;
#   4. a new crates/*/src/*.rs file under 20 lines appears
#      outside the allowlist (fresh stub not yet in manifest);
#   5. a src/*.rs module is never declared (`mod name;` or
#      `include!("name.rs")`) anywhere in its crate — the
#      orphan/unwiring form of tombstoning. Only real code
#      counts: a commented-out or quoted declaration
#      (`// mod foo;`) does not mask an orphan
#      (tools/check_guard_wiring.py declared-modules);
#   6. a baseline capability id (tools/capability-
#      baseline.txt) vanishes from LOCAL_CAPABILITIES in
#      capabilities.rs, or a new id is advertised with no
#      baseline row (run
#      tools/update_capability_baseline.py --write);
#   7. an EN/BN string key (tools/string-baseline.txt)
#      vanishes from strings.slint, a new key has no
#      baseline row, or a value is empty/untranslated/
#      script-swapped/placeholder-mismatched, or an
#      S.<key> is used but undefined (run
#      tools/update_string_baseline.py --write);
#   8. the workflow mirror docs/rust-ci-workflow.yml drifts
#      from .github/workflows/rust-ci.yml, or the guard job /
#      its `needs` wiring vanishes from the workflow. Only
#      YAML structure counts: a needle surviving in a YAML
#      comment, step name or echoed block scalar does not
#      mask a deleted job (tools/check_guard_wiring.py
#      workflow);
#   9. any release-version source (Cargo.toml, Android
#      manifest, Cargo.lock, changelog, release notes,
#      READMEs) drifts from tools/version-baseline.txt, or
#      the release job trigger is pinned to one major
#      version again (run tools/bump_version.py --check);
#  10. a WCAG contrast pair drops below AA
#      (tools/check_contrast.py);
#  11. a 48px touch hit area overlaps a neighbour, a
#      sub-48 Flickable clips an expanded hit, or a
#      BottomSheet loses its scrollable region
#      (tools/check_touch_targets.py, slice15; ~2s, its
#      mutant suite is manual/nightly, not per-push).
#
# Intentional tombstones (allowlisted, do not resurrect):
#   store_forward.rs / mesh_sync.rs — peer-custody offline
#     delivery, removed by owner directive 2026-12-19
#     (online P2P + public-DHT mailbox instead).
#   mesh_vpn.rs (aether-messaging) — unauthenticated duplicate
#     core deleted; real mesh VPN is aether_media::vpn, wired
#     by mesh_vpn_app, capability still advertised.
#   mailbox_map_app.rs — renamed relay_map_app.rs.
#   story_dht_health_app.rs — folded into story_dht_app.
#   ui/main.slint — 8-line unimported stub, app.slint is real.
#   plugin_app.rs — plugin support dropped by owner order
#     2026-12-23 (wasmi compile cost); one-line note only.
#   src/main.rs files — thin entry shims.
set -eu
cd "$(dirname "$0")/.."

fail=0
note_fail() { echo "FEATURE GUARD: $1"; fail=1; }

# 1. DHT mailbox guard (files, wiring, capabilities).
if ! sh tools/check-dht-mailbox-guard.sh; then
    note_fail "DHT mailbox guard failed (see above)"
fi

# 2. Manifest floors.
while IFS="$(printf '\t')" read -r file floor; do
    case "$file" in ''|'#'*) continue ;; esac
    if [ ! -f "$file" ]; then
        note_fail "MISSING guarded file: $file"
        continue
    fi
    lines=$(wc -l < "$file")
    if [ "$lines" -lt "$floor" ]; then
        note_fail "STUBBED/GUTTED ($lines lines, floor $floor): $file"
    fi
done < tools/feature-guard-manifest.tsv

# Allowlist predicate for checks 3-5.
allowlisted() {
    case "$1" in
        crates/aether-messaging/src/store_forward.rs|\
        crates/aether-messaging/src/mesh_sync.rs|\
        crates/aether-messaging/src/mesh_vpn.rs|\
        crates/aether-app/src/mailbox_map_app.rs|\
        crates/aether-app/src/story_dht_health_app.rs|\
        crates/aether-app/src/plugin_app.rs|\
        crates/aether-app/ui/main.slint|\
        crates/*/src/main.rs)
            return 0 ;;
        *) return 1 ;;
    esac
}

# 2b. Every in-scope feature file is manifested. A new file
# without a row is unprotected against later stubbing, so
# this fails until the auto-update tool adds it (safe:
# add/raise only, never lower/remove — see its docstring).
for file in $(find crates \( -path '*/src/*.rs' \
        -o -path '*/ui/*.slint' \
        -o -path '*/android/java/*.java' \) | sort); do
    allowlisted "$file" && continue
    if ! awk -F '\t' -v f="$file" \
            '$1 == f { found = 1 } END { exit !found }' \
            tools/feature-guard-manifest.tsv; then
        note_fail "UNMANIFESTED feature file: $file (run: python3 tools/update_feature_guard_manifest.py --write)"
    fi
done

# 3. Tombstone/prototype markers anywhere in source.
# PRESENT-ONLY failure: these strings must never appear.
# Their ABSENCE is the desired state and must never fail
# the guard (CI #122 inverted this: it treated 32 vanished
# TODO/stub strings as a feature removal — removing a
# TODO by implementing the feature is progress, not a
# tombstone). Never baseline these strings as required.
# The raw grep is intentional here, unlike the wiring
# checks: a marker in a comment still fails (present-only
# policy, unchanged by the masking fix).
markers='tombstone overwrites legacy|tombstone stub|intentionally removed|online-only stub|feature removed|not implemented yet|not yet implemented|TODO: implement|TODO: send media via relay|TODO: real QR scan|TODO: real BLE scan|TODO: real WiFi-Direct discovery|TODO: wire real relay upload|TODO: verify with real STUN|unimplemented!|todo!|stub implementation|stub impl|placeholder implementation|dummy implementation|fake implementation|mock implementation'
for file in $(grep -rliE "$markers" crates --include='*.rs' \
        --include='*.java' --include='*.slint' | sort); do
    allowlisted "$file" && continue
    note_fail "TOMBSTONE/PROTOTYPE MARKER in $file: $(grep -inE "$markers" "$file" | head -n 1)"
done

# 4+5. Small/orphan src modules. Declared-module set built
# once (mod declarations + include! of a sibling .rs) by
# the python helper, which masks comments/strings first:
# the old raw grep counted `// mod foo;`, `/* mod foo; */`
# and `"mod foo;"` as declarations, masking an unwired
# orphan. Fail closed if python3/helper is unavailable
# rather than silently skipping the orphan check (the
# small-stub check below still runs).
declared=$(mktemp ./.feature-guard-declared.XXXXXX)
trap 'rm -f "$declared"' EXIT
declared_ok=0
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; orphan modules unchecked"
elif python3 tools/check_guard_wiring.py declared-modules \
        > "$declared"; then
    declared_ok=1
else
    note_fail "declared-module scan failed (see above); orphan modules unchecked"
fi
for file in $(find crates -path '*/src/*.rs' | sort); do
    allowlisted "$file" && continue
    lines=$(wc -l < "$file")
    if [ "$lines" -lt 20 ]; then
        note_fail "SUSPECT STUB ($lines lines, not allowlisted): $file"
    fi
    [ "$declared_ok" -eq 1 ] || continue
    base=$(basename "$file" .rs)
    case "$base" in lib|main|mod) continue ;; esac
    if ! grep -qx "$base" "$declared"; then
        note_fail "ORPHAN MODULE never declared: $file"
    fi
done

# 6. Capability baseline (tools/capability-baseline.txt)
# vs LOCAL_CAPABILITIES, both directions. The strict
# parser in the update tool is the single source of truth
# (ids from the array itself in real code only — a
# commented-out copy of the array or a quoted id in a
# comment must not mask a removal; duplicate/malformed/
# empty also block). It is read-only under --check. Fail
# closed if python3 is unavailable rather than silently
# skipping the check. (The old awk/sed re-parse here
# counted a commented-out array header as advertised.)
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; capability baseline unchecked"
elif ! python3 tools/update_capability_baseline.py --check; then
    note_fail "capability baseline failed (see above; run: python3 tools/update_capability_baseline.py --write)"
fi

# 7. EN/BN string baseline + translation completeness.
# The strict parser in the update tool is the single
# source of truth (key set both directions, empty/
# untranslated/script-swapped/placeholder values,
# used-but-undefined S.<key>, unescaped quotes). It is
# read-only under --check. Fail closed if python3 is
# unavailable rather than silently skipping the check.
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; EN/BN string baseline unchecked"
elif ! python3 tools/update_string_baseline.py --check; then
    note_fail "EN/BN string baseline failed (see above; run: python3 tools/update_string_baseline.py --write)"
fi

# 8. Workflow self-wiring + mirror sync. (If the job itself is
# deleted from the workflow this script cannot run in CI at
# all — run it locally before every push; see audit doc.)
if ! cmp -s .github/workflows/rust-ci.yml docs/rust-ci-workflow.yml; then
    note_fail "workflow mirror drift: docs/rust-ci-workflow.yml != .github/workflows/rust-ci.yml"
fi
# The python helper checks YAML structure, not raw text:
# the old needle greps passed with every needle surviving
# only in YAML comments / a step name, a trailing comment
# (`needs: android-apk # never clippy`) false-failed the
# re-gate check, and a block-list `needs:` re-gate was
# missed entirely. Owner directive 2026-12-20: the APK job
# must never wait on quality jobs again (clippy/test/
# android-check are manual + nightly only); the helper
# fails if any needs (scalar/flow/block) re-gates it.
# Fail closed if python3 is unavailable.
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; workflow wiring unchecked"
elif ! python3 tools/check_guard_wiring.py workflow; then
    fail=1
fi

# 9. Version/release consistency (tools/bump_version.py is
# the single source of truth; read-only under --check).
# Fail closed if python3 is unavailable.
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; version consistency unchecked"
elif ! python3 tools/bump_version.py --check; then
    note_fail "version guard failed (see above; bump with tools/bump_version.py)"
fi

# 10. WCAG contrast (tools/check_contrast.py): theme text
# pairs AA 4.5 / non-text 3.0 on every surface, light+dark,
# avatar palette, accent-text + selection invariants.
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; contrast unchecked"
elif ! python3 tools/check_contrast.py; then
    note_fail "contrast guard failed (see above; docs/audit/accessibility.md)"
fi

# 11. Touch-target exclusivity (tools/check_touch_targets.py,
# slice15): nominal 48px is not exclusive -- a centred
# expansion must not steal a wrong-target strip from a
# neighbour, a sub-48 Flickable must not clip an expanded
# hit, and every BottomSheet keeps a shrinkable scroll
# region. Fail closed if python3 is unavailable.
if ! command -v python3 >/dev/null 2>&1; then
    note_fail "python3 unavailable; touch targets unchecked"
elif ! python3 tools/check_touch_targets.py; then
    note_fail "touch guard failed (see above; docs/audit/accessibility-i18n-slice15.md)"
fi

if [ "$fail" -ne 0 ]; then
    echo "FEATURE GUARD FAILED — a feature was stubbed, gutted,"
    echo "unwired or de-advertised. Restore it (bundles listed in"
    echo "docs/audit/feature-tombstone-guard.md); do not push."
    echo "Baseline drift only? Run: python3 tools/prepush_guard.py"
    exit 1
fi
echo "Feature guard OK"
