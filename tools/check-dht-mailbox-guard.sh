#!/bin/sh
# DHT mailbox tombstone guard.
#
# Owner directive (2026-12-19, latest): the public DHT
# mailbox is PRESERVED — instant send, receiver sees it on
# coming online even if the sender has gone offline, no
# server, no peer custody; the storage-check helper keeps
# deposits seeded and instantly re-seeds on expiry/loss.
# Only peer-custody offline delivery (store_forward.rs /
# mesh_sync.rs) stays removed.
#
# A parallel "online-only" slice repeatedly tombstoned the
# files below. Run this before every push; it fails if any
# guarded file is a tombstone stub or its wiring vanished.
# Wiring counts only in real code: the old raw greps passed
# with all 22 wiring items commented out / quoted in
# strings, so the checks delegate to the masking helper
# (tools/check_guard_wiring.py dht-wiring; capability ids
# via the strict LOCAL_CAPABILITIES parser). The tombstone
# marker grep below stays raw: present-only, a marker in a
# comment still fails.
# Restore copies live outside the tree in
# ~/workspace/aether-dht-guard/{messaging,app}/ plus the
# older bundles listed in docs/audit/dht-mailbox-guard.md.
set -eu
cd "$(dirname "$0")/.."

fail=0
check_file() {
    file=$1
    min_lines=$2
    if [ ! -f "$file" ]; then
        echo "MISSING: $file"
        fail=1
        return
    fi
    lines=$(wc -l < "$file")
    if [ "$lines" -lt "$min_lines" ]; then
        echo "TOMBSTONED/STUB ($lines lines, want >= $min_lines): $file"
        fail=1
    fi
    if grep -qi 'tombstone overwrites legacy' "$file"; then
        echo "TOMBSTONE MARKER: $file"
        fail=1
    fi
}

# Core (aether-messaging)
check_file crates/aether-messaging/src/dht_mailbox.rs 1000
check_file crates/aether-messaging/src/dht_storage_check.rs 300
check_file crates/aether-messaging/src/dht_seed_keeper.rs 80
check_file crates/aether-messaging/src/story_dht_mailbox.rs 150
check_file crates/aether-messaging/src/sos_mailbox.rs 80
check_file crates/aether-messaging/src/media_mailbox.rs 80
check_file crates/aether-messaging/src/group_media_mailbox.rs 200
# App wiring (aether-app)
check_file crates/aether-app/src/dht_mailbox_app.rs 500
check_file crates/aether-app/src/story_dht_app.rs 300
check_file crates/aether-app/src/dht_storage_health_app.rs 60
check_file crates/aether-app/src/group_media_app.rs 200

# Wiring: module declarations (7 messaging pub mod + 4 app
# mod), node-loop / send-path call sites (poll x2,
# publish_queued, deposit_sos, queue_story, ensure_seeded)
# and capability advertisement (5 ids) — 22 checks, in
# real code only, via the masking helper. Fail closed if
# python3 is unavailable rather than silently skipping.
if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 unavailable; DHT wiring unchecked"
    fail=1
elif ! python3 tools/check_guard_wiring.py dht-wiring; then
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo "DHT MAILBOX GUARD FAILED — restore from ~/workspace/aether-dht-guard/ (see docs/audit/dht-mailbox-guard.md); do not push tombstones."
    exit 1
fi
echo "DHT mailbox guard OK"
