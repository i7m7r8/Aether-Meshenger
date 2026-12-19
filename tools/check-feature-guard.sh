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
#      or below its line floor (stubbed or >50% gutted);
#   3. a tombstone/stub marker appears in any Rust/Java/Slint
#      source outside the intentional-tombstone allowlist;
#   4. a new crates/*/src/*.rs file under 20 lines appears
#      outside the allowlist (fresh stub not yet in manifest);
#   5. a src/*.rs module is never declared (`mod name;` or
#      `include!("name.rs")`) anywhere in its crate — the
#      orphan/unwiring form of tombstoning;
#   6. a baseline capability id vanishes from
#      LOCAL_CAPABILITIES in capabilities.rs;
#   7. the workflow mirror docs/rust-ci-workflow.yml drifts
#      from .github/workflows/rust-ci.yml, or the guard job /
#      its `needs` wiring vanishes from the workflow.
#
# Intentional tombstones (allowlisted, do not resurrect):
#   store_forward.rs / mesh_sync.rs — peer-custody offline
#     delivery, removed by owner directive 2026-12-19
#     (online P2P + public-DHT mailbox instead).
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
        crates/aether-app/src/mailbox_map_app.rs|\
        crates/aether-app/src/story_dht_health_app.rs|\
        crates/aether-app/ui/main.slint|\
        crates/*/src/main.rs)
            return 0 ;;
        *) return 1 ;;
    esac
}

# 3. Tombstone markers anywhere in source.
markers='tombstone overwrites legacy|tombstone stub|intentionally removed|online-only stub|feature removed|not implemented yet|TODO: implement|unimplemented!()|todo!()'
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

# 6. Baseline capability ids (LOCAL_CAPABILITIES, 2026-12-19).
# Adding ids is fine; removing one is a feature removal.
for cap in view_once disappearing_timer_sync message_edit_delete \
    reactions polls stories channels channel_history_sync \
    channel_poll_reaction_pin_history group_typing group_media \
    channel_media_dht_mailbox dht_mailbox media_dht_mailbox \
    story_dht_mailbox sos_dht_mailbox group_media_dht_mailbox \
    rich_typing seen_events live_location linked_devices \
    call_forking group_call_forking reaction_device_copy \
    username frame_padding sealed_sender relay_forward \
    group_call screen_share mesh_vpn contact_requests presence \
    cover_traffic whiteboard whiteboard_text \
    whiteboard_text_transform whiteboard_shapes \
    whiteboard_shape_transform whiteboard_image \
    signed_key_rotation key_rotation_gossip sos_mesh \
    sos_location_update sos_location_update_dht_mailbox \
    sframe_media sframe_authorship; do
    if ! grep -q "\"$cap\"" crates/aether-messaging/src/capabilities.rs; then
        note_fail "CAPABILITY REMOVED: $cap"
    fi
done

# 7. Workflow self-wiring + mirror sync. (If the job itself is
# deleted from the workflow this script cannot run in CI at
# all — run it locally before every push; see audit doc.)
if ! cmp -s .github/workflows/rust-ci.yml docs/rust-ci-workflow.yml; then
    note_fail "workflow mirror drift: docs/rust-ci-workflow.yml != .github/workflows/rust-ci.yml"
fi
for needle in 'feature-guard:' 'check-feature-guard.sh' \
    'needs: [feature-guard]' 'needs: [feature-guard, fmt, clippy, test, android-check]'; do
    if ! grep -qF "$needle" .github/workflows/rust-ci.yml; then
        note_fail "workflow guard wiring missing: $needle"
    fi
done

if [ "$fail" -ne 0 ]; then
    echo "FEATURE GUARD FAILED — a feature was stubbed, gutted,"
    echo "unwired or de-advertised. Restore it (bundles listed in"
    echo "docs/audit/feature-tombstone-guard.md); do not push."
    exit 1
fi
echo "Feature guard OK"
