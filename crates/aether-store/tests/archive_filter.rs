//! Archive-filter tests: what the backup/export payload
//! contains, asserted through the public `aether-store` API
//! only (`export_all_tables` / `for_each_backup_row` /
//! `import_all_tables` / `import_backup_rows` — the exact row
//! stream `aether-app`'s streaming backup seals under the
//! backup passphrase).
//!
//! The never-export filter (`aether_store::archive_filter`)
//! runs at this layer in both directions, so these tests pin
//! exclusions, not leaks: device-bound push registration
//! (incl. private keys), peers' push endpoints, media local
//! paths, TURN URL/username/credential, app-lock PIN verifier
//! and the linked-device book never enter an archive, and an
//! old/hostile archive cannot restore them. Documented keeps
//! (safety numbers, media file names, prekey store,
//! registration lock) are pinned as present so the policy is
//! explicit, not accidental. See
//! `docs/audit/profile-account-privacy.md`.
//!
//! The backup file itself is passphrase-encrypted (Argon2id +
//! ChaCha20-Poly1305 chunks), so "excluded" here means: absent
//! from the decrypted archive and from a restored store.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::error::Error;

use aether_store::{ContactRecord, MediaRecord, MessageRecord, SettingsRecord, Store, Zeroizing};

type TestResult = Result<(), Box<dyn Error>>;

/// The 17 value tables the backup row stream may contain.
/// Anything else (store header, search/message/media indexes)
/// is derived or key material and must never be archived.
const VALUE_TABLES: [&str; 17] = [
    "app_state",
    "contacts",
    "conversations",
    "dag_commits",
    "dag_meta",
    "drafts",
    "emoji_sets",
    "groups",
    "media",
    "messages",
    "pending_group_deliveries",
    "pending_reactions",
    "polls",
    "reactions",
    "scheduled_messages",
    "settings",
    "sticker_packs",
];

fn open_store() -> Result<(tempfile::TempDir, Store), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path().join("store.redb"), Zeroizing::new([7_u8; 32]))?;
    Ok((dir, store))
}

/// Whole exported snapshot rendered as text, for marker search.
/// (`serde_json::Value`'s `Debug` prints string contents.)
fn export_text(store: &Store) -> Result<String, Box<dyn Error>> {
    Ok(format!("{:?}", store.export_all_tables()?))
}

/// A store seeded with one of every never-export field class,
/// each carrying a unique marker string.
fn seeded_store() -> Result<(tempfile::TempDir, Store), Box<dyn Error>> {
    let (dir, store) = open_store()?;
    store.put_contact(&ContactRecord {
        peer_id: "peer-1".to_owned(),
        display_name: "Peer One".to_owned(),
        safety_number: Some("SAFETY-NUMBER-MARKER".to_owned()),
        verified: true,
        blocked: false,
        push_endpoint: Some("yzpush1;fcm=PEER-PUSH-ENDPOINT-MARKER".to_owned()),
        created_millis: 1,
    })?;
    store.put_media(&MediaRecord {
        id: "media-1".to_owned(),
        kind: "image".to_owned(),
        file_name: Some("FILE-NAME-MARKER.jpg".to_owned()),
        mime_type: Some("image/jpeg".to_owned()),
        size_bytes: 3,
        blake3_hex: "abc123".to_owned(),
        local_path: Some("/home/someone/LOCAL-PATH-MARKER/media-1.jpg".to_owned()),
    })?;
    store.put_message(&MessageRecord {
        id: "msg-1".to_owned(),
        conversation_id: "conv-1".to_owned(),
        sender_id: "peer-1".to_owned(),
        kind: "text".to_owned(),
        body: "hello archive".to_owned(),
        reply_to: None,
        media_id: None,
        sent_millis: 2,
        status: "sent".to_owned(),
        edited_millis: None,
        forwarded_from: None,
        expires_at_millis: None,
    })?;
    let mut settings = SettingsRecord {
        display_name: "Me".to_owned(),
        turn_url: "turn:turn.example.org:3478".to_owned(),
        turn_username: "TURN-USERNAME-MARKER".to_owned(),
        ..SettingsRecord::default()
    };
    settings.turn_credential = "TURN-CREDENTIAL-MARKER".into();
    store.put_settings(&settings)?;
    // App-layer blobs under the exact keys `aether-app` uses for
    // device-bound state (values simplified to marker strings;
    // the store treats app_state as opaque JSON, which is the
    // point — nothing filters by key).
    for (key, marker) in [
        ("push_state", "OWN-PUSH-STATE-MARKER"),
        ("app_lock_pin", "APP-LOCK-PIN-VERIFIER-MARKER"),
        ("linked_devices", "LINKED-DEVICE-ID-AND-NAME-MARKER"),
        ("prekey_store", "PREKEY-SECRET-MARKER"),
        ("registration_lock", "REGISTRATION-LOCK-VERIFIER-MARKER"),
    ] {
        store.put_app_state(key, &marker.to_owned())?;
    }
    Ok((dir, store))
}

#[test]
fn export_excludes_store_header_and_index_tables() -> TestResult {
    let (_dir, store) = seeded_store()?;
    let tables = store.export_all_tables()?;
    let names: BTreeSet<&str> = tables.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = VALUE_TABLES.into_iter().collect();
    assert_eq!(names, expected, "backup table set drifted");
    // Named explicitly so a failure says which key material or
    // derived index started being archived: the header holds
    // the Argon2id salt/params + key-check canary, the indexes
    // hold keyed word/trigram hashes.
    for forbidden in [
        "store_header",
        "msg_by_conv",
        "word_index",
        "trigram_index",
        "typo_index",
        "media_by_conv",
        "media_by_hash",
    ] {
        assert!(
            !names.contains(forbidden),
            "{forbidden} must not be archived"
        );
    }
    Ok(())
}

#[test]
fn streaming_backup_rows_exclude_header_and_indexes_too() -> TestResult {
    // `for_each_backup_row` is the path the real streaming
    // backup uses; it must not be wider than `export_all_tables`.
    let (_dir, store) = seeded_store()?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut rows = 0_usize;
    store.for_each_backup_row(|table, _key, _json| -> Result<(), String> {
        seen.insert(table.to_owned());
        rows += 1;
        Ok(())
    })?;
    // Exact: 1 contact + 1 media + 1 message + 1 settings +
    // 2 allowed app_state (prekey_store, registration_lock);
    // push_state / app_lock_pin / linked_devices are dropped.
    assert_eq!(rows, 6, "filtered streaming row count drifted");
    for table in &seen {
        assert!(
            VALUE_TABLES.contains(&table.as_str()),
            "streaming backup emitted non-value table {table}"
        );
    }
    Ok(())
}

#[test]
fn export_contains_no_passphrase_or_store_key_fields() -> TestResult {
    // The backup passphrase and the auto-backup passphrase are
    // never written to the store (auto-backup keeps its
    // passphrase in a separate sealed file in `aether-app`), and
    // the store key / header salt have no row representation.
    // Pin that no field by those names appears in the payload
    // of a fully seeded store, so a future record field cannot
    // quietly start archiving them.
    let (_dir, store) = seeded_store()?;
    let text = export_text(&store)?;
    for forbidden in [
        "passphrase",
        "auto_backup_passphrase",
        "store_key",
        "header_v2",
        "aether store key check",
    ] {
        assert!(
            !text.contains(forbidden),
            "archive payload must not contain {forbidden:?}"
        );
    }
    Ok(())
}

#[test]
fn export_excludes_contact_push_endpoint_keeps_safety_number() -> TestResult {
    // Policy: peers' push endpoints are bearer-style wake
    // addresses for third parties — excluded, re-learned after
    // restore. Safety numbers are derived from public identity
    // keys; the verified state is kept on purpose.
    let (_dir, store) = seeded_store()?;
    let text = export_text(&store)?;
    assert!(
        !text.contains("PEER-PUSH-ENDPOINT-MARKER"),
        "peer push endpoint must not be archived"
    );
    assert!(text.contains("SAFETY-NUMBER-MARKER"));
    let tables = store.export_all_tables()?;
    assert_eq!(tables["contacts"].len(), 1);
    assert_eq!(
        tables["contacts"][0].1["push_endpoint"],
        serde_json::Value::Null
    );
    Ok(())
}

#[test]
fn export_excludes_media_local_path_keeps_file_name() -> TestResult {
    // Absolute local paths (username + directory layout) never
    // leave; the file name is the user's own media metadata
    // and names the restored file, so it is kept.
    let (_dir, store) = seeded_store()?;
    let text = export_text(&store)?;
    assert!(
        !text.contains("LOCAL-PATH-MARKER"),
        "media local_path must not be archived"
    );
    assert!(text.contains("FILE-NAME-MARKER"));
    let tables = store.export_all_tables()?;
    assert_eq!(tables["media"].len(), 1);
    assert_eq!(tables["media"][0].1["local_path"], serde_json::Value::Null);
    Ok(())
}

#[test]
fn export_excludes_turn_url_username_and_credential() -> TestResult {
    // The TURN credential is a portable password; URL and
    // username go with it (a relay config without its
    // credential only restores a broken relay). Re-enter TURN
    // on the new device.
    let (_dir, store) = seeded_store()?;
    let text = export_text(&store)?;
    for marker in [
        "TURN-CREDENTIAL-MARKER",
        "TURN-USERNAME-MARKER",
        "turn.example.org",
    ] {
        assert!(!text.contains(marker), "{marker} must not be archived");
    }
    // The rest of settings still archives.
    assert!(text.contains("\"Me\""));
    Ok(())
}

#[test]
fn export_excludes_device_bound_app_state_blobs() -> TestResult {
    // Own push registration (endpoint/token/VAPID +
    // subscription private keys), the app-lock PIN verifier
    // and the linked-device book are device-bound: dropped,
    // regenerated/re-linked on the new device. Prekey secrets
    // and the registration-lock verifier are kept on purpose
    // (restore continuity / the restore gate, same class as
    // the identity secret in the backup meta).
    let (_dir, store) = seeded_store()?;
    let text = export_text(&store)?;
    for marker in [
        "OWN-PUSH-STATE-MARKER",
        "APP-LOCK-PIN-VERIFIER-MARKER",
        "LINKED-DEVICE-ID-AND-NAME-MARKER",
    ] {
        assert!(!text.contains(marker), "{marker} must not be archived");
    }
    for marker in ["PREKEY-SECRET-MARKER", "REGISTRATION-LOCK-VERIFIER-MARKER"] {
        assert!(text.contains(marker), "{marker} is a documented keep");
    }
    // Exact counts: only the two allowed app_state rows, and
    // six rows in total across every table.
    let tables = store.export_all_tables()?;
    let app_keys: Vec<&str> = tables["app_state"]
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(app_keys, ["prekey_store", "registration_lock"]);
    let total: usize = tables.values().map(Vec::len).sum();
    assert_eq!(total, 6, "filtered export row count drifted");
    Ok(())
}

#[test]
fn import_of_filtered_export_restores_no_never_export_fields() -> TestResult {
    let (_dir, store) = seeded_store()?;
    let snapshot = store.export_all_tables()?;
    let (_dir2, restored) = open_store()?;
    let written = restored.import_all_tables(&snapshot, true)?;
    assert_eq!(written, 6, "import written count drifted");
    let text = export_text(&restored)?;
    for marker in [
        "PEER-PUSH-ENDPOINT-MARKER",
        "LOCAL-PATH-MARKER",
        "TURN-CREDENTIAL-MARKER",
        "OWN-PUSH-STATE-MARKER",
        "APP-LOCK-PIN-VERIFIER-MARKER",
        "LINKED-DEVICE-ID-AND-NAME-MARKER",
    ] {
        assert!(!text.contains(marker), "{marker} must not be restored");
    }
    Ok(())
}

#[test]
fn import_drops_never_export_fields_from_old_or_hostile_snapshot() -> TestResult {
    // A pre-filter archive (or a hostile one) carries the
    // markers verbatim; import must drop/scrub them anyway.
    let mut tables: BTreeMap<String, Vec<(String, serde_json::Value)>> = BTreeMap::new();
    tables.insert(
        "app_state".to_owned(),
        vec![
            (
                "push_state".to_owned(),
                serde_json::json!("OWN-PUSH-STATE-MARKER"),
            ),
            (
                "app_lock_pin".to_owned(),
                serde_json::json!("APP-LOCK-PIN-VERIFIER-MARKER"),
            ),
            (
                "linked_devices".to_owned(),
                serde_json::json!("LINKED-DEVICE-ID-AND-NAME-MARKER"),
            ),
            (
                "linked_sync_watermarks".to_owned(),
                serde_json::json!("LINKED-SYNC-MARKER"),
            ),
            (
                "push_exchange_book_v1".to_owned(),
                serde_json::json!("PUSH-EXCHANGE-MARKER"),
            ),
            (
                "prekey_store".to_owned(),
                serde_json::json!("PREKEY-SECRET-MARKER"),
            ),
        ],
    );
    tables.insert(
        "contacts".to_owned(),
        vec![(
            "peer-1".to_owned(),
            serde_json::json!({
                "peer_id": "peer-1",
                "display_name": "Peer One",
                "safety_number": "SAFETY-NUMBER-MARKER",
                "verified": true,
                "blocked": false,
                "push_endpoint": "yzpush1;fcm=PEER-PUSH-ENDPOINT-MARKER",
                "created_millis": 1,
            }),
        )],
    );
    tables.insert(
        "media".to_owned(),
        vec![(
            "media-1".to_owned(),
            serde_json::json!({
                "id": "media-1",
                "kind": "image",
                "file_name": "FILE-NAME-MARKER.jpg",
                "mime_type": "image/jpeg",
                "size_bytes": 3,
                "blake3_hex": "abc123",
                "local_path": "/home/someone/LOCAL-PATH-MARKER/media-1.jpg",
            }),
        )],
    );
    let (_dir, restored) = open_store()?;
    // Exact: 1 allowed app_state + 1 contact + 1 media.
    let written = restored.import_all_tables(&tables, true)?;
    assert_eq!(written, 3, "hostile import written count drifted");
    let text = export_text(&restored)?;
    for marker in [
        "OWN-PUSH-STATE-MARKER",
        "APP-LOCK-PIN-VERIFIER-MARKER",
        "LINKED-DEVICE-ID-AND-NAME-MARKER",
        "LINKED-SYNC-MARKER",
        "PUSH-EXCHANGE-MARKER",
        "PEER-PUSH-ENDPOINT-MARKER",
        "LOCAL-PATH-MARKER",
    ] {
        assert!(!text.contains(marker), "{marker} must not be restored");
    }
    assert!(text.contains("PREKEY-SECRET-MARKER"));
    assert!(text.contains("SAFETY-NUMBER-MARKER"));
    Ok(())
}

#[test]
fn streaming_import_writer_drops_and_scrubs_too() -> TestResult {
    // The streaming restore path (`BackupRowWriter`) mirrors
    // the snapshot import filter, with one producer contract:
    // a media row's `local_path` is kept because the producer
    // rewrites it to the file it just restored on this device
    // (archive-supplied paths are cleared by the producer).
    let (_dir, store) = open_store()?;
    let written = store.import_backup_rows(true, |writer| -> Result<(), String> {
        writer
            .write_row("app_state", "push_state", br#""OWN-PUSH-STATE-MARKER""#)
            .map_err(|e| e.to_string())?;
        writer
            .write_row("app_state", "known_peers", br#""peer-blob""#)
            .map_err(|e| e.to_string())?;
        writer
            .write_row(
                "contacts",
                "peer-1",
                br#"{"peer_id":"peer-1","display_name":"Peer One","safety_number":null,"verified":false,"blocked":false,"push_endpoint":"yzpush1;fcm=PEER-PUSH-ENDPOINT-MARKER","created_millis":1}"#,
            )
            .map_err(|e| e.to_string())?;
        writer
            .write_row(
                "media",
                "media-1",
                br#"{"id":"media-1","kind":"image","file_name":"photo.jpg","mime_type":"image/jpeg","size_bytes":3,"blake3_hex":"abc123","local_path":"/restored/downloads/abc-photo.jpg"}"#,
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    // Exact: known_peers + contact + media; push_state dropped.
    assert_eq!(written, 3, "streaming import written count drifted");
    let contact = store.get_contact("peer-1")?.expect("contact restored");
    assert_eq!(contact.push_endpoint, None);
    let media = store.get_media("media-1")?.expect("media restored");
    assert_eq!(
        media.local_path.as_deref(),
        Some("/restored/downloads/abc-photo.jpg")
    );
    let text = export_text(&store)?;
    assert!(!text.contains("OWN-PUSH-STATE-MARKER"));
    assert!(!text.contains("PEER-PUSH-ENDPOINT-MARKER"));
    // Re-export scrubs the restored local path again.
    assert!(!text.contains("/restored/downloads"));
    Ok(())
}
