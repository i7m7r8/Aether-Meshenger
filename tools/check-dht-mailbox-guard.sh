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
check_grep() {
    pattern=$1
    file=$2
    if ! grep -q "$pattern" "$file"; then
        echo "WIRING MISSING: '$pattern' not in $file"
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

# Module declarations
for m in dht_mailbox dht_storage_check dht_seed_keeper \
         story_dht_mailbox sos_mailbox media_mailbox \
         group_media_mailbox; do
    check_grep "pub mod $m;" crates/aether-messaging/src/lib.rs
done
for m in dht_mailbox_app story_dht_app dht_storage_health_app \
         group_media_app; do
    check_grep "mod $m;" crates/aether-app/src/lib.rs
done

# Node-loop / send-path wiring
check_grep 'dht_mailbox_app::poll' crates/aether-app/src/lib.rs
check_grep 'story_dht_app::poll' crates/aether-app/src/lib.rs
check_grep 'dht_mailbox_app::publish_queued' crates/aether-app/src/lib.rs
check_grep 'deposit_sos' crates/aether-app/src/sos_app.rs
check_grep 'queue_story' crates/aether-app/src/stories_app.rs
check_grep 'ensure_seeded' crates/aether-app/src/dht_mailbox_app.rs

# Capability advertisement
for c in dht_mailbox media_dht_mailbox story_dht_mailbox \
         sos_dht_mailbox group_media_dht_mailbox; do
    check_grep "\"$c\"" crates/aether-messaging/src/capabilities.rs
done

if [ "$fail" -ne 0 ]; then
    echo "DHT MAILBOX GUARD FAILED — restore from ~/workspace/aether-dht-guard/ (see docs/audit/dht-mailbox-guard.md); do not push tombstones."
    exit 1
fi
echo "DHT mailbox guard OK"
