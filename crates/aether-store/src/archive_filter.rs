//! Archive (backup) never-export filter — the canonical table.
//!
//! An archive is identity + history portability, NOT a device
//! clone. Device-bound state must never leave in it, or
//! restoring on a new phone would resurrect the old device's
//! push registration (including its VAPID/subscription private
//! keys), its linked-device slot, its app-lock PIN verifier and
//! its filesystem paths. The same filter runs on import, so an
//! old (pre-filter) or hostile archive cannot reintroduce that
//! state either. It lives in `aether-store` because every
//! backup path funnels through the store row stream
//! (`for_each_backup_row` / `export_all_tables` on export,
//! `import_backup_rows` / `import_all_tables` on import);
//! `aether-messaging::linked_devices` re-exports it for the
//! slice5 callers. Filtering only in the app layer (the slice5
//! state) left the store API and every import path leaking.
//!
//! Policy decisions, deliberately documented rather than
//! accidental:
//!
//! * Peers' push endpoints are **excluded** (nulled in contact
//!   rows): they are bearer-style wake addresses for third
//!   parties, stale after peer rotation, and re-learned from
//!   invites/DHT after restore. Peer network candidates /
//!   known-peer invites are kept — addresses are already
//!   published in signed DHT records, unlike bearer tokens.
//! * The TURN URL, username and credential are **excluded**
//!   together: the credential is a portable password, and a
//!   URL/username without it only restores a broken relay.
//!   Re-enter TURN on the new device.
//! * Safety numbers and media file names are **kept**: a
//!   safety number is derived from public identity keys (the
//!   verified flag is the valuable part), and a file name is
//!   the user's own media metadata needed to name restored
//!   files. Absolute `local_path`s are excluded.
//! * `prekey_store` and `registration_lock` are **kept**:
//!   same class as the identity secret in the backup meta —
//!   restore continuity / the restore gate itself.
//! * A bare `device_id` field is **kept**: endpoint ids are
//!   public (published in signed DHT records), and required
//!   fields in the revocation cache / trust books carry it —
//!   scrubbing it corrupted those books on restore and
//!   silently un-revoked devices. This device's own slot
//!   (`own_device_id`, `primary_public`, the
//!   `device_credentials_v1` book) is still excluded.
//! * Unknown `app_state` keys are kept (history books —
//!   channels, stories, call history, the slice13 avatar cache
//!   under `slice13_avatar:<hash>` — are the user's data), so
//!   a new device-bound blob must be added here when it is
//!   created; the `push_` / `linked_` / `*passphrase*` patterns
//!   catch the obvious families by construction.

/// `app_state` keys that are never archived, by exact name.
/// The pattern rules in [`archive_row_allowed`] cover the
/// `push_*` and `linked_*` families; these are the named
/// singletons plus the pre-pattern spellings, kept explicit so
/// the table reads as the audit checklist.
pub const ARCHIVE_NEVER_EXPORT_APP_STATE_KEYS: &[&str] = &[
    // Own push registration: UnifiedPush/FCM tokens and
    // endpoint, GMS VAPID + subscription private keys, auth
    // secret, endpoint generation. Regenerated on restore.
    "push_state",
    "push_endpoint",
    "push_registration",
    "push_token",
    "push_exchange_book_v1",
    // Peers' push endpoints learned before a contact row
    // exists: a peer->endpoint map, so no field name for the
    // field scrub to catch — the whole book is bearer wake
    // addresses for third parties, same policy as contact
    // rows. The key-watch revocation set is push runtime too.
    "pending_peer_push_endpoints_v1",
    "key_watch_revoked_v1",
    // Push-adjacent device runtime state (ringing episode,
    // key-watch leases): meaningless on another device.
    "ringing_episode_v1",
    "key_watch_leases_v1",
    // Linked-device book and every sync book: the restored
    // device must not claim the old device's slot/role, and
    // sync watermarks/dedupe/tombstones are per-device-pair
    // state that re-syncs after a fresh link.
    "linked_devices",
    "linked_sync_watermarks",
    "linked_sync_dedupe",
    "linked_sync_pending_edits",
    "linked_revoked_devices",
    "linked_contact_tombstones",
    "linked_conversation_infos",
    "linked_metadata_book",
    "linked_sync_triggers",
    "linked_bundle_progress",
    "linked_trust_snapshot_versions",
    "peer_device_lists",
    // Own device credential (primary-signed authorisation
    // for THIS device slot) and own revocation sequence:
    // restoring either would let the new device claim the
    // old slot or roll the revocation sequence back.
    "device_credentials_v1",
    "own_revocation_seq_v1",
    "revocation_last_published",
    // Channel descriptor publish ledger + pending joins:
    // the ledger would suppress the new device's first
    // publish for an epoch it never published in, and a
    // pending join carries the link secret for an action
    // this device never took.
    "channel_descriptor_ledger_v1",
    "channel_pending_joins_v1",
    // Passphrase / PIN material, however stored. The app-lock
    // PIN verifier is a screen lock for the old device; the
    // registration lock itself (`registration_lock`) is kept
    // on purpose — it is the restore gate.
    "backup_passphrase",
    "auto_backup_passphrase",
    "identity_passphrase",
    "app_lock_pin",
    "registration_lock_pin",
];

/// Field names scrubbed from any archived row, at any nesting
/// depth. Option-typed fields (`push_endpoint`, `local_path`,
/// …) are nulled so typed restore parsing still succeeds; the
/// rest are removed (their record fields are all
/// `#[serde(default)]` or inside opaque app-state blobs).
pub const ARCHIVE_NEVER_EXPORT_FIELDS: &[&str] = &[
    // Bearer wake addresses / push registration secrets,
    // including the nested spellings inside `push_state`-shaped
    // blobs if one ever rides inside an allowed row.
    "push_endpoint",
    "push_token",
    "unifiedpush_token",
    "unifiedpush_endpoint",
    "fcm_token",
    "gms_vapid_private",
    "gms_subscription_private",
    "gms_auth_secret",
    "gms_token",
    // This device's identity-as-device. (`device_id` alone
    // is a public endpoint id and a required field in
    // revocation/trust books — see module docs.)
    "own_device_id",
    "primary_public",
    // Filesystem paths of the exporting device.
    "local_path",
    "file_path",
    // Credentials and PIN/passphrase material.
    "passphrase",
    "backup_passphrase",
    "auto_backup_passphrase",
    "turn_url",
    "turn_username",
    "turn_credential",
    "pin_hash",
];

/// Fields nulled rather than removed when scrubbing (typed
/// `Option` fields in store records).
const NULLABLE_FIELDS: &[&str] = &[
    "push_endpoint",
    "push_token",
    "unifiedpush_token",
    "unifiedpush_endpoint",
    "fcm_token",
    "local_path",
    "file_path",
];

/// Whether an archive row may be exported/imported at all.
/// Applied identically in both directions.
#[must_use]
pub fn archive_row_allowed(table: &str, key: &str) -> bool {
    if table != "app_state" {
        return true;
    }
    !ARCHIVE_NEVER_EXPORT_APP_STATE_KEYS.contains(&key)
        && !key.starts_with("push_")
        && !key.starts_with("linked_")
        && !key.contains("passphrase")
}

/// Scrub never-export fields from one archive row's JSON,
/// recursively. Returns how many fields were removed/nulled.
pub fn scrub_archive_row(value: &mut serde_json::Value) -> usize {
    scrub_inner(value, true)
}

/// As [`scrub_archive_row`], but keeps `local_path`: the
/// streaming-restore producer rewrites media rows to point at
/// files it just wrote under the restoring device's own
/// `downloads/` (or nulls the path), and that freshly-written
/// local path is the one legitimate `local_path` in a restore.
/// The producer must never pass an archive-supplied path
/// through — `backup_stream_app::scan` clears it first.
pub(crate) fn scrub_archive_row_keep_local_path(value: &mut serde_json::Value) -> usize {
    scrub_inner(value, false)
}

fn scrub_inner(value: &mut serde_json::Value, scrub_local_path: bool) -> usize {
    match value {
        serde_json::Value::Object(map) => {
            let mut removed = 0;
            for key in NULLABLE_FIELDS {
                if *key == "local_path" && !scrub_local_path {
                    continue;
                }
                if map.get(*key).is_some_and(|value| !value.is_null()) {
                    map.insert((*key).to_string(), serde_json::Value::Null);
                    removed += 1;
                }
            }
            map.retain(|key, _| {
                let keep = !ARCHIVE_NEVER_EXPORT_FIELDS.contains(&key.as_str())
                    || NULLABLE_FIELDS.contains(&key.as_str())
                    || (key == "local_path" && !scrub_local_path);
                if !keep {
                    removed += 1;
                }
                keep
            });
            for child in map.values_mut() {
                removed += scrub_inner(child, scrub_local_path);
            }
            removed
        }
        serde_json::Value::Array(items) => items
            .iter_mut()
            .map(|item| scrub_inner(item, scrub_local_path))
            .sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_policy_table() {
        for key in ARCHIVE_NEVER_EXPORT_APP_STATE_KEYS {
            assert!(!archive_row_allowed("app_state", key), "{key}");
        }
        // Pattern families.
        for key in [
            "push_anything_new",
            "linked_anything_new",
            "my_passphrase_blob",
        ] {
            assert!(!archive_row_allowed("app_state", key), "{key}");
        }
        // Kept on purpose (see module docs).
        for key in [
            "prekey_store",
            "registration_lock",
            "known_peers",
            "peer_candidates_v1",
            "extra_settings",
            "privacy_settings_updated_millis",
            "slice13_avatar:abc123",
            // Revocation/trust books restore on purpose:
            // signed public facts, not this device's slot.
            "revocation_cache_v1",
            "trust_book_v1",
        ] {
            assert!(archive_row_allowed("app_state", key), "{key}");
        }
        assert!(archive_row_allowed("messages", "m1"));
        assert!(archive_row_allowed("contacts", "peer-1"));
    }

    #[test]
    fn scrub_counts_and_nesting() {
        let mut row = serde_json::json!({
            "peer_id": "bob",
            "push_endpoint": "https://push.example/x",
            "device_id": "phone",
            "own_device_id": "phone",
            "nested": [{
                "local_path": "/data/x.jpg",
                "passphrase": "hunter2",
                "gms_vapid_private": "vapid-secret",
                "body": "hi",
            }],
            "turn_url": "turn:turn.example.org:3478",
            "turn_username": "ada",
            "turn_credential": "turn-secret",
            "safety_number": "12345",
            "file_name": "photo.jpg",
        });
        // push_endpoint, own_device_id, local_path,
        // passphrase, gms_vapid_private, turn_url,
        // turn_username, turn_credential = 8. The bare
        // `device_id` (public endpoint id, required in
        // revocation/trust books) is kept on purpose.
        assert_eq!(scrub_archive_row(&mut row), 8);
        assert_eq!(row["device_id"], "phone");
        assert_eq!(row["push_endpoint"], serde_json::Value::Null);
        assert_eq!(row["nested"][0]["local_path"], serde_json::Value::Null);
        let text = row.to_string();
        for banned in [
            "push.example",
            "/data/x.jpg",
            "hunter2",
            "vapid-secret",
            "turn-secret",
            "turn.example.org",
            "\"ada\"",
        ] {
            assert!(!text.contains(banned), "{banned} leaked: {text}");
        }
        // Documented keeps survive.
        assert!(text.contains("bob") && text.contains("hi"));
        assert!(text.contains("12345") && text.contains("photo.jpg"));
        // Idempotent: a second scrub removes nothing.
        assert_eq!(scrub_archive_row(&mut row), 0);
    }

    #[test]
    fn keep_local_path_variant() {
        let mut row = serde_json::json!({
            "local_path": "/restored/downloads/abc-photo.jpg",
            "push_endpoint": "https://push.example/x",
        });
        assert_eq!(scrub_archive_row_keep_local_path(&mut row), 1);
        assert_eq!(row["local_path"], "/restored/downloads/abc-photo.jpg");
        assert_eq!(row["push_endpoint"], serde_json::Value::Null);
    }
}
