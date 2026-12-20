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
#      orphan/unwiring form of tombstoning;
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
#      its `needs` wiring vanishes from the workflow;
#   9. any release-version source (Cargo.toml, Android
#      manifest, Cargo.lock, changelog, release notes,
#      READMEs) drifts from tools/version-baseline.txt, or
#      the release job trigger is pinned to one major
#      version again (run tools/bump_version.py --check).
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
markers='tombstone overwrites legacy|tombstone stub|intentionally removed|online-only stub|feature removed|not implemented yet|not yet implemented|TODO: implement|TODO: send media via relay|TODO: real QR scan|TODO: real BLE scan|TODO: real WiFi-Direct discovery|TODO: wire real relay upload|TODO: verify with real STUN|unimplemented!|todo!|stub implementation|stub impl|placeholder implementation|dummy implementation|fake implementation|mock implementation'
for file in $(grep -rliE "$markers" crates --include='*.rs' \
        --include='*.java' --include='*.slint' | sort); do
    allowlisted "$file" && continue
    note_fail "TOMBSTONE/PROTOTYPE MARKER in $file: $(grep -inE "$markers" "$file" | head -n 1)"
done

# 4+5. Small/orphan src modules. Declared-module set built
# once (mod declarations + include! of a sibling .rs).
declared=$(mktemp ./.feature-guard-declared.XXXXXX)
trap 'rm -f "$declared"' EXIT
grep -rhE 'mod[[:space:]]+[a-z_][a-z0-9_]*[[:space:]]*;' \
    crates --include='*.rs' \
    | sed -E 's/.*mod[[:space:]]+([a-z_][a-z0-9_]*)[[:space:]]*;.*/\1/' \
    | sort -u > "$declared"
grep -rhE 'include!\("[a-z_][a-z0-9_]*\.rs"\)' \
    crates --include='*.rs' \
    | sed -E 's/.*include!\("([a-z_][a-z0-9_]*)\.rs"\).*/\1/' \
    >> "$declared"
for file in $(find crates -path '*/src/*.rs' | sort); do
    allowlisted "$file" && continue
    lines=$(wc -l < "$file")
    if [ "$lines" -lt 20 ]; then
        note_fail "SUSPECT STUB ($lines lines, not allowlisted): $file"
    fi
    base=$(basename "$file" .rs)
    case "$base" in lib|main|mod) continue ;; esac
    if ! grep -qx "$base" "$declared"; then
        note_fail "ORPHAN MODULE never declared: $file"
    fi
done

# 6. Capability baseline (tools/capability-baseline.txt)
# vs LOCAL_CAPABILITIES, both directions. Ids are read
# from the array itself, not grepped anywhere in the file:
# a mention in a comment/test must not mask a removal.
# A baseline id missing from the array is a de-advertised
# feature; an advertised id with no baseline row is
# unprotected against later removal. The update tool adds
# rows and never removes without --allow-remove + --reason.
cap_source=crates/aether-messaging/src/capabilities.rs
cap_baseline=tools/capability-baseline.txt
local_caps=$(awk '/pub const LOCAL_CAPABILITIES/{flag=1} \
        flag{print} flag && /\];/{exit}' "$cap_source" \
    | sed 's|//.*||' \
    | grep -o '"[^"]*"' | tr -d '"' | sort || true)
if [ -z "$local_caps" ]; then
    note_fail "LOCAL_CAPABILITIES array empty or not found in $cap_source"
fi
for cap in $(printf '%s\n' "$local_caps" | uniq -d); do
    note_fail "DUPLICATE CAPABILITY ID: $cap"
done
if [ ! -f "$cap_baseline" ]; then
    note_fail "MISSING capability baseline: $cap_baseline"
else
    for line in $(grep -vE '^(#.*)?$' "$cap_baseline" \
            | grep -vE '^[a-z0-9_]+$' || true); do
        note_fail "MALFORMED BASELINE LINE: $line"
    done
    baseline_caps=$(grep -v '^#' "$cap_baseline" \
        | grep -v '^$' | sort || true)
    if [ -z "$baseline_caps" ]; then
        note_fail "capability baseline empty: $cap_baseline"
    fi
    for cap in $(printf '%s\n' "$baseline_caps" | uniq -d); do
        note_fail "DUPLICATE BASELINE CAPABILITY ID: $cap"
    done
    local_flat=" $(printf '%s' "$local_caps" | tr '\n' ' ') "
    baseline_flat=" $(printf '%s' "$baseline_caps" | tr '\n' ' ') "
    for cap in $baseline_caps; do
        case "$local_flat" in
            *" $cap "*) ;;
            *) note_fail "CAPABILITY REMOVED: $cap" ;;
        esac
    done
    for cap in $local_caps; do
        case "$baseline_flat" in
            *" $cap "*) ;;
            *) note_fail "UNBASELINED CAPABILITY: $cap (run: python3 tools/update_capability_baseline.py --write)" ;;
        esac
    done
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
for needle in 'feature-guard:' 'check-feature-guard.sh' \
    'android-apk:' 'AetherMesh-rust-arm64-apk' 'needs: android-apk'; do
    if ! grep -qF "$needle" .github/workflows/rust-ci.yml; then
        note_fail "workflow guard wiring missing: $needle"
    fi
done
# Owner directive 2026-12-20: the APK job must never wait on
# quality jobs again (clippy/test/android-check are manual +
# nightly only). Fail if a needs line re-gates it.
if grep -qE '^[[:space:]]*needs:.*(clippy|test|android-check)' .github/workflows/rust-ci.yml; then
    note_fail "workflow re-gates APK on quality jobs (needs clippy/test/android-check)"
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

if [ "$fail" -ne 0 ]; then
    echo "FEATURE GUARD FAILED — a feature was stubbed, gutted,"
    echo "unwired or de-advertised. Restore it (bundles listed in"
    echo "docs/audit/feature-tombstone-guard.md); do not push."
    echo "Baseline drift only? Run: python3 tools/prepush_guard.py"
    exit 1
fi
echo "Feature guard OK"
