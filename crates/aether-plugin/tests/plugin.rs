//! slice14: plugin package/registry/runtime tests with a
//! hand-assembled guest module (no wat dependency in the
//! shipped build; the encoder here is test-only).

use std::collections::BTreeSet;

use aether_crypto::HybridSigningKeypair;
use aether_messaging::transfer_control::{PluginCapability, PluginManifest};
use aether_plugin::{
    ArchiveEntry, ArchiveEntryKind, AuditKind, EventKind, PackageFile, PluginError, PluginEvent,
    PluginRegistry, PluginRegistryState, extract_entries, sign_package, verify_package,
};
use zeroize::Zeroizing;

// --- minimal WASM encoder (test-only) ---

fn leb_u32(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn leb_i32(mut value: i32, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        let sign = byte & 0x40 != 0;
        if (value == 0 && !sign) || (value == -1 && sign) {
            out.push(byte);
            break;
        }
        byte |= 0x80;
        out.push(byte);
    }
}

fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    leb_u32(u32::try_from(body.len()).unwrap(), out);
    out.extend_from_slice(body);
}

fn name(text: &str, out: &mut Vec<u8>) {
    leb_u32(u32::try_from(text.len()).unwrap(), out);
    out.extend_from_slice(text.as_bytes());
}

/// Types: 0:(i32,i32)->i32 1:(i32x4)->i32 2:(i32x6)->i32 3:()->i32
fn type_index(arity: usize) -> u32 {
    match arity {
        0 => 3,
        2 => 0,
        4 => 1,
        6 => 2,
        _ => panic!("arity"),
    }
}

struct Guest {
    imports: Vec<(String, usize)>,
    body: Vec<u8>,
    data: Vec<(u32, Vec<u8>)>,
}

impl Guest {
    fn build(&self) -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        // Type section.
        let mut types = vec![4u8];
        for arity in [2usize, 4, 6, 0] {
            types.push(0x60);
            leb_u32(u32::try_from(arity).unwrap(), &mut types);
            types.extend(std::iter::repeat_n(0x7f, arity));
            types.push(1);
            types.push(0x7f);
        }
        section(1, &types, &mut out);
        // Import section (module "aether" unless name has a dot).
        if !self.imports.is_empty() {
            let mut imports = Vec::new();
            leb_u32(u32::try_from(self.imports.len()).unwrap(), &mut imports);
            for (import_name, arity) in &self.imports {
                let (module, field) = match import_name.split_once('.') {
                    Some((module, field)) => (module, field),
                    None => ("aether", import_name.as_str()),
                };
                name(module, &mut imports);
                name(field, &mut imports);
                imports.push(0x00);
                leb_u32(type_index(*arity), &mut imports);
            }
            section(2, &imports, &mut out);
        }
        // Function section: on_event type 0.
        section(3, &[1, 0], &mut out);
        // Memory section: 1 page min, 128 pages max. The max
        // must be LEB128 (128 = 0x80 0x01); a raw 128 byte is
        // a continuation bit and corrupts every later section
        // ("module rejected: unexpected end-of-file").
        let mut memory = vec![1u8, 0x01, 1];
        leb_u32(128, &mut memory);
        section(5, &memory, &mut out);
        // Export section.
        let mut exports = vec![2u8];
        name("memory", &mut exports);
        exports.extend_from_slice(&[0x02, 0]);
        name("on_event", &mut exports);
        exports.push(0x00);
        leb_u32(u32::try_from(self.imports.len()).unwrap(), &mut exports);
        section(7, &exports, &mut out);
        // Code section.
        let mut code = vec![1u8];
        let mut func = vec![0u8]; // no locals
        func.extend_from_slice(&self.body);
        func.push(0x0b);
        leb_u32(u32::try_from(func.len()).unwrap(), &mut code);
        code.extend_from_slice(&func);
        section(10, &code, &mut out);
        // Data section.
        if !self.data.is_empty() {
            let mut data = Vec::new();
            leb_u32(u32::try_from(self.data.len()).unwrap(), &mut data);
            for (offset, bytes) in &self.data {
                data.push(0x00);
                data.push(0x41);
                leb_i32(i32::try_from(*offset).unwrap(), &mut data);
                data.push(0x0b);
                leb_u32(u32::try_from(bytes.len()).unwrap(), &mut data);
                data.extend_from_slice(bytes);
            }
            section(11, &data, &mut out);
        }
        out
    }

    fn call(&self, import_name: &str) -> u32 {
        u32::try_from(
            self.imports
                .iter()
                .position(|(name, _)| name == import_name)
                .unwrap(),
        )
        .unwrap()
    }
}

fn i32_const(value: i32) -> Vec<u8> {
    let mut out = vec![0x41];
    leb_i32(value, &mut out);
    out
}

fn call(index: u32) -> Vec<u8> {
    let mut out = vec![0x10];
    leb_u32(index, &mut out);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

// Data layout: 0:"chat-1" 32:"hello from plugin" 64:"greeting"
// 96:"secret-pref-value" 128:"msg-9" 256: scratch buffer.
fn standard_data() -> Vec<(u32, Vec<u8>)> {
    vec![
        (0, b"chat-1".to_vec()),
        (32, b"hello from plugin".to_vec()),
        (64, b"greeting".to_vec()),
        (96, b"secret-pref-value".to_vec()),
        (128, b"msg-9".to_vec()),
    ]
}

fn manifest(capabilities: &[PluginCapability]) -> PluginManifest {
    PluginManifest {
        id: "org.example.test".into(),
        name: "Test Plugin".into(),
        version: "1.0.0".into(),
        host_api_min: 1,
        host_api_max: 1,
        capabilities: capabilities.iter().copied().collect::<BTreeSet<_>>(),
        author_fingerprint_hex: String::new(),
    }
}

fn package(
    keypair: &HybridSigningKeypair,
    capabilities: &[PluginCapability],
    guest: &Guest,
) -> Vec<u8> {
    sign_package(
        manifest(capabilities),
        vec![PackageFile {
            path: "plugin.wasm".into(),
            bytes: guest.build(),
        }],
        keypair,
    )
    .unwrap()
}

fn registry() -> PluginRegistry {
    PluginRegistry::new(PluginRegistryState::default(), Zeroizing::new([7u8; 32]))
}

fn send_guest() -> Guest {
    let guest = Guest {
        imports: vec![("send_message".into(), 4), ("edit_message".into(), 6)],
        body: Vec::new(),
        data: standard_data(),
    };
    let body = seq(&[
        i32_const(0),
        i32_const(6),
        i32_const(32),
        i32_const(17),
        call(guest.call("send_message")),
        vec![0x1a], // drop
        i32_const(0),
        i32_const(6),
        i32_const(128),
        i32_const(5),
        i32_const(32),
        i32_const(17),
        call(guest.call("edit_message")),
    ]);
    Guest { body, ..guest }
}

const SEND_CAPS: &[PluginCapability] = &[PluginCapability::ChatObserve, PluginCapability::ChatSend];

#[test]
fn install_disabled_then_grant_send_edit_observe_with_attribution() {
    let keypair = HybridSigningKeypair::generate();
    let bytes = package(&keypair, SEND_CAPS, &send_guest());
    let mut registry = registry();
    let preview = registry.preview(&bytes).unwrap();
    assert!(preview.exfiltration_warning);
    assert!(!preview.is_upgrade);
    assert_eq!(preview.capability_diff.added.len(), 2);
    assert_eq!(
        preview.author_fingerprint_hex,
        aether_crypto::fingerprint_hex(&keypair.verifying_key().to_bytes())
    );
    registry.install(&bytes, false, 1000).unwrap();
    let installed = registry.get("org.example.test").unwrap();
    assert!(!installed.enabled, "install must start disabled");
    assert_eq!(installed.grants, [] as [aether_plugin::GrantRecord; 0]);

    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    assert!(matches!(
        registry.run_event("org.example.test", &event, 1000),
        Err(PluginError::Denied(_))
    ));

    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    // Enabled but ungranted import: denial, not a disable.
    assert!(matches!(
        registry.run_event("org.example.test", &event, 1000),
        Err(PluginError::Denied(_))
    ));
    assert!(registry.get("org.example.test").unwrap().enabled);

    registry
        .grant(
            "org.example.test",
            PluginCapability::ChatSend,
            Some("chat-1"),
            None,
            1000,
        )
        .unwrap();
    let outcome = registry
        .run_event("org.example.test", &event, 1000)
        .unwrap();
    assert_eq!(outcome.sends.len(), 2);
    assert_eq!(outcome.sends[0].text, "hello from plugin");
    assert_eq!(outcome.sends[0].edit_message_id, None);
    assert_eq!(outcome.sends[1].edit_message_id.as_deref(), Some("msg-9"));
    assert_eq!(outcome.sends[0].attribution.plugin_id, "org.example.test");
    assert_eq!(
        outcome.sends[0].attribution.author_fingerprint_hex,
        preview.author_fingerprint_hex
    );
    assert!(outcome.fuel_used > 0);
    let kinds: Vec<AuditKind> = registry.audit().iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::Install));
    assert!(kinds.contains(&AuditKind::Grant));
    assert!(kinds.contains(&AuditKind::Send));
    assert!(kinds.contains(&AuditKind::Edit));

    // Observe is gated per conversation, same gate as send.
    let observe = PluginEvent {
        kind: EventKind::Observe,
        conversation: Some("chat-2".into()),
        payload: b"hi".to_vec(),
    };
    assert!(matches!(
        registry.run_event("org.example.test", &observe, 1000),
        Err(PluginError::Denied(_))
    ));
    registry
        .grant(
            "org.example.test",
            PluginCapability::ChatObserve,
            Some("chat-2"),
            None,
            1000,
        )
        .unwrap();
    registry
        .run_event("org.example.test", &observe, 1000)
        .unwrap();
    assert!(
        registry
            .audit()
            .iter()
            .any(|e| e.kind == AuditKind::ObserveDelivered)
    );
    // Audit never carries content.
    let audit_json = serde_json::to_string(registry.audit()).unwrap();
    assert!(!audit_json.contains("hello from plugin"));
}

#[test]
fn trap_and_fuel_exhaustion_disable_plugin_not_app() {
    let keypair = HybridSigningKeypair::generate();
    for body in [
        vec![0x00], // unreachable
        // loop { br 0 } ; i32.const 0
        seq(&[vec![0x03, 0x40, 0x0c, 0x00, 0x0b], i32_const(0)]),
        // memory.grow by 1000 pages (over the 8 MiB cap) traps.
        seq(&[i32_const(1000), vec![0x40, 0x00, 0x1a], i32_const(0)]),
    ] {
        let guest = Guest {
            imports: Vec::new(),
            body,
            data: Vec::new(),
        };
        let bytes = package(&keypair, &[], &guest);
        let mut registry = registry();
        registry.install(&bytes, false, 1000).unwrap();
        registry
            .set_enabled("org.example.test", true, 1000)
            .unwrap();
        let event = PluginEvent {
            kind: EventKind::Invoke,
            conversation: None,
            payload: Vec::new(),
        };
        assert!(matches!(
            registry.run_event("org.example.test", &event, 1000),
            Err(PluginError::Trapped(_))
        ));
        assert!(!registry.get("org.example.test").unwrap().enabled);
        assert!(registry.audit().iter().any(|e| e.kind == AuditKind::Trap));
        // Registry still fully usable afterwards.
        registry.uninstall("org.example.test", 1000).unwrap();
    }
}

#[test]
fn unknown_import_disables_and_bad_host_pointers_are_refused() {
    let keypair = HybridSigningKeypair::generate();
    let guest = Guest {
        imports: vec![("env.open_socket".into(), 2)],
        body: i32_const(0),
        data: Vec::new(),
    };
    let bytes = package(&keypair, &[], &guest);
    // Not `registry`: that binding would shadow the
    // `registry()` constructor fn for the fuzz loop below,
    // which needs a fresh registry per case (E0618).
    let mut unknown_import_registry = registry();
    unknown_import_registry
        .install(&bytes, false, 1000)
        .unwrap();
    unknown_import_registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    assert!(matches!(
        unknown_import_registry.run_event("org.example.test", &event, 1000),
        Err(PluginError::Trapped(_))
    ));
    assert!(
        !unknown_import_registry
            .get("org.example.test")
            .unwrap()
            .enabled
    );

    // Host-boundary fuzz: wild pointers/lengths return
    // BAD_INPUT (-3) to the guest, never panic the host.
    for (ptr, len) in [
        (-1, 6),
        (0, -1),
        (i32::MAX, 6),
        (60_000, 6_000),
        (0, i32::MAX),
    ] {
        let guest = Guest {
            imports: vec![("send_message".into(), 4)],
            body: seq(&[
                i32_const(ptr),
                i32_const(len),
                i32_const(32),
                i32_const(17),
                call(0),
            ]),
            data: standard_data(),
        };
        let bytes = package(&keypair, SEND_CAPS, &guest);
        let mut fuzz_registry = registry();
        fuzz_registry.install(&bytes, false, 1000).unwrap();
        fuzz_registry
            .set_enabled("org.example.test", true, 1000)
            .unwrap();
        fuzz_registry
            .grant(
                "org.example.test",
                PluginCapability::ChatSend,
                Some("chat-1"),
                None,
                1000,
            )
            .unwrap();
        let outcome = fuzz_registry
            .run_event("org.example.test", &event, 1000)
            .unwrap();
        assert_eq!(outcome.guest_status, -3, "ptr={ptr} len={len}");
        assert_eq!(outcome.sends, [] as [aether_plugin::SentMessage; 0]);
    }
}

#[test]
fn prefs_and_storage_are_encrypted_and_uninstall_deletes_all() {
    let keypair = HybridSigningKeypair::generate();
    let guest = Guest {
        imports: vec![
            ("prefs_set".into(), 4),
            ("prefs_get".into(), 4),
            ("compose_result".into(), 2),
        ],
        body: Vec::new(),
        data: standard_data(),
    };
    let body = seq(&[
        i32_const(64),
        i32_const(8),
        i32_const(96),
        i32_const(17),
        call(guest.call("prefs_set")),
        vec![0x1a],
        i32_const(64),
        i32_const(8),
        i32_const(256),
        i32_const(64),
        call(guest.call("prefs_get")),
    ]);
    let guest = Guest { body, ..guest };
    let caps = [PluginCapability::Prefs, PluginCapability::ComposeTransform];
    let bytes = package(&keypair, &caps, &guest);
    let mut registry = registry();
    registry.install(&bytes, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    registry
        .grant(
            "org.example.test",
            PluginCapability::Prefs,
            None,
            None,
            1000,
        )
        .unwrap();
    // The guest also imports compose_result; a known import
    // for an ungranted capability is Denied at load, even if
    // this body never calls it.
    registry
        .grant(
            "org.example.test",
            PluginCapability::ComposeTransform,
            None,
            None,
            1000,
        )
        .unwrap();
    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    let outcome = registry
        .run_event("org.example.test", &event, 1000)
        .unwrap();
    assert_eq!(outcome.guest_status, 17, "prefs_get returned the value len");
    let state_json = serde_json::to_string(registry.state()).unwrap();
    assert!(
        !state_json.contains("secret-pref-value"),
        "preference plaintext must never persist"
    );
    // Reopen from persisted state: value still readable.
    let state: PluginRegistryState = serde_json::from_str(&state_json).unwrap();
    let mut registry = PluginRegistry::new(state, Zeroizing::new([7u8; 32]));
    let outcome = registry
        .run_event("org.example.test", &event, 1000)
        .unwrap();
    assert_eq!(outcome.guest_status, 17);
    registry.uninstall("org.example.test", 1000).unwrap();
    assert!(registry.get("org.example.test").is_none());
    let state_json = serde_json::to_string(registry.state()).unwrap();
    assert!(!state_json.contains("secret-pref-value"));
    assert!(
        registry
            .audit()
            .iter()
            .any(|e| e.kind == AuditKind::Uninstall)
    );
}

#[test]
fn grant_expiry_revocation_epoch_and_stale_grants() {
    let keypair = HybridSigningKeypair::generate();
    let bytes = package(&keypair, SEND_CAPS, &send_guest());
    let mut registry = registry();
    registry.install(&bytes, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    registry
        .grant(
            "org.example.test",
            PluginCapability::ChatSend,
            Some("chat-1"),
            Some(2000),
            1000,
        )
        .unwrap();
    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    registry
        .run_event("org.example.test", &event, 1999)
        .unwrap();
    // Expired: the send import is no longer granted anywhere.
    assert!(matches!(
        registry.run_event("org.example.test", &event, 2000),
        Err(PluginError::Denied(_))
    ));
    // Revoke bumps the epoch; a stale-epoch grant restored
    // from an old snapshot is denied.
    registry
        .grant(
            "org.example.test",
            PluginCapability::ChatSend,
            Some("chat-1"),
            None,
            3000,
        )
        .unwrap();
    let mut state = registry.into_state();
    state.plugins.get_mut("org.example.test").unwrap().grants[0].epoch = 999;
    let mut registry = PluginRegistry::new(state, Zeroizing::new([7u8; 32]));
    assert!(matches!(
        registry.run_event("org.example.test", &event, 3000),
        Err(PluginError::Denied(_))
    ));
}

#[test]
fn upgrade_rules_author_pin_diff_and_no_auto_grant() {
    let keypair = HybridSigningKeypair::generate();
    let other = HybridSigningKeypair::generate();
    let mut registry = registry();
    let v1 = package(&keypair, &[PluginCapability::Prefs], &send_guest());
    registry.install(&v1, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    registry
        .grant(
            "org.example.test",
            PluginCapability::Prefs,
            None,
            None,
            1000,
        )
        .unwrap();

    // Author change = new plugin, refused as an upgrade.
    let foreign = package(&other, &[PluginCapability::Prefs], &send_guest());
    let preview = registry.preview(&foreign).unwrap();
    assert!(preview.author_changed);
    assert!(matches!(
        registry.install(&foreign, true, 1000),
        Err(PluginError::AuthorChanged(_))
    ));

    // Added capability needs explicit confirmation.
    let mut v2_manifest = manifest(&[PluginCapability::Prefs, PluginCapability::ChatSend]);
    v2_manifest.version = "2.0.0".into();
    let v2 = sign_package(
        v2_manifest,
        vec![PackageFile {
            path: "plugin.wasm".into(),
            bytes: send_guest().build(),
        }],
        &keypair,
    )
    .unwrap();
    assert!(matches!(
        registry.install(&v2, false, 1000),
        Err(PluginError::CapabilityDiffUnconfirmed)
    ));
    registry.install(&v2, true, 1000).unwrap();
    let installed = registry.get("org.example.test").unwrap();
    assert!(!installed.enabled, "upgrade re-disables");
    assert!(
        installed
            .grants
            .iter()
            .all(|grant| grant.capability != PluginCapability::ChatSend),
        "added capabilities are never auto-granted"
    );

    // Downgrade refused.
    assert!(matches!(
        registry.install(&v1, true, 1000),
        Err(PluginError::Downgrade { .. })
    ));
}

#[test]
fn archive_extraction_and_package_tamper_refusals() {
    for (path, kind) in [
        ("../evil.wasm", ArchiveEntryKind::File),
        ("/abs.wasm", ArchiveEntryKind::File),
        ("a/../../b", ArchiveEntryKind::File),
        ("a\\b.wasm", ArchiveEntryKind::File),
        ("link.wasm", ArchiveEntryKind::Symlink),
        ("dir", ArchiveEntryKind::Directory),
    ] {
        assert!(
            extract_entries(vec![ArchiveEntry {
                path: path.into(),
                kind,
                bytes: vec![1],
            }])
            .is_err(),
            "{path}"
        );
    }
    assert!(
        extract_entries(vec![
            ArchiveEntry {
                path: "plugin.wasm".into(),
                kind: ArchiveEntryKind::File,
                bytes: vec![1],
            },
            ArchiveEntry {
                path: "plugin.wasm".into(),
                kind: ArchiveEntryKind::File,
                bytes: vec![2],
            },
        ])
        .is_err()
    );

    let keypair = HybridSigningKeypair::generate();
    let bytes = package(&keypair, SEND_CAPS, &send_guest());
    verify_package(&bytes).unwrap();
    // Deterministic mutation fuzz: flipping any sampled byte
    // must fail verification, never panic.
    let mut state = 0x1234_5678u32;
    for _ in 0..300 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let index = usize::try_from(state).unwrap() % bytes.len();
        let mut mutated = bytes.clone();
        mutated[index] ^= 0x5a;
        assert!(verify_package(&mutated).is_err(), "byte {index}");
    }
    for garbage in [
        &b""[..],
        b"not a package",
        b"AETHER-PLUGIN-PACKAGE-V1\n\xff\xff",
    ] {
        assert!(verify_package(garbage).is_err());
    }
}

#[test]
fn host_call_rate_cap() {
    let keypair = HybridSigningKeypair::generate();
    let guest = Guest {
        imports: vec![("log".into(), 2)],
        body: Vec::new(),
        data: standard_data(),
    };
    // 300 log calls, return the last status: the cap is 256.
    let mut body = Vec::new();
    for index in 0..300 {
        body.extend(i32_const(0));
        body.extend(i32_const(6));
        body.extend(call(0));
        if index < 299 {
            body.push(0x1a);
        }
    }
    let guest = Guest { body, ..guest };
    let bytes = package(&keypair, &[], &guest);
    let mut registry = registry();
    registry.install(&bytes, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    let outcome = registry
        .run_event("org.example.test", &event, 1000)
        .unwrap();
    assert_eq!(outcome.guest_status, -2, "rate cap returns LIMIT");
    assert_eq!(outcome.logs.len(), 256);
}

#[test]
fn bad_input_host_calls_count_toward_the_cap() {
    // 300 log calls with an invalid pointer: each returns
    // BAD_INPUT (-3) until the 256 host-call cap, then
    // LIMIT (-2). Bad input must not bypass the cap.
    let keypair = HybridSigningKeypair::generate();
    let mut body = Vec::new();
    for index in 0..300 {
        body.extend(i32_const(-1));
        body.extend(i32_const(6));
        body.extend(call(0));
        if index < 299 {
            body.push(0x1a);
        }
    }
    let guest = Guest {
        imports: vec![("log".into(), 2)],
        body,
        data: standard_data(),
    };
    let bytes = package(&keypair, &[], &guest);
    let mut registry = registry();
    registry.install(&bytes, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    let event = PluginEvent {
        kind: EventKind::Invoke,
        conversation: None,
        payload: Vec::new(),
    };
    let outcome = registry
        .run_event("org.example.test", &event, 1000)
        .unwrap();
    assert_eq!(outcome.guest_status, -2, "bad-input calls hit the cap");
    assert_eq!(outcome.logs, [] as [String; 0]);
}

#[test]
fn media_and_ui_panel_host_is_bounded_and_grant_gated() {
    // Runtime host exists and is bounded (output cap +
    // allows() gate); the app surface is absent and the
    // app refuses these grants (see plugin_app.rs).
    let keypair = HybridSigningKeypair::generate();
    let guest = Guest {
        imports: vec![
            ("submit_audio_frame".into(), 2),
            ("submit_video_frame".into(), 2),
            ("ui_panel_result".into(), 2),
        ],
        body: Vec::new(),
        data: standard_data(),
    };
    let body = seq(&[
        i32_const(32),
        i32_const(17),
        call(guest.call("submit_audio_frame")),
        vec![0x1a],
        i32_const(32),
        i32_const(17),
        call(guest.call("submit_video_frame")),
        vec![0x1a],
        i32_const(32),
        i32_const(17),
        call(guest.call("ui_panel_result")),
    ]);
    let guest = Guest { body, ..guest };
    let caps = [
        PluginCapability::MediaAudio,
        PluginCapability::MediaVideo,
        PluginCapability::UiPanel,
    ];
    let bytes = package(&keypair, &caps, &guest);
    let mut registry = registry();
    registry.install(&bytes, false, 1000).unwrap();
    registry
        .set_enabled("org.example.test", true, 1000)
        .unwrap();
    // Ungranted: media event denied before load.
    let audio = PluginEvent {
        kind: EventKind::MediaAudio,
        conversation: None,
        payload: vec![1, 2, 3],
    };
    assert!(matches!(
        registry.run_event("org.example.test", &audio, 1000),
        Err(PluginError::Denied(_))
    ));
    for capability in caps {
        registry
            .grant("org.example.test", capability, None, None, 1000)
            .unwrap();
    }
    let outcome = registry
        .run_event("org.example.test", &audio, 1000)
        .unwrap();
    assert_eq!(outcome.guest_status, 0);
    assert_eq!(outcome.audio_frames, vec![b"hello from plugin".to_vec()]);
    assert_eq!(outcome.video_frames, vec![b"hello from plugin".to_vec()]);
    assert_eq!(outcome.ui_panel.as_deref(), Some("hello from plugin"));
    // Revoking one capability removes its host function:
    // the import policy then denies the whole run.
    registry
        .revoke("org.example.test", PluginCapability::UiPanel, None, 1000)
        .unwrap();
    assert!(matches!(
        registry.run_event("org.example.test", &audio, 1000),
        Err(PluginError::Denied(_))
    ));
}
