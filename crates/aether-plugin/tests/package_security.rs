//! Extra sub-slice G: package/extraction fuzz + install-policy
//! tests through the public API only. Complements
//! `tests/plugin.rs` (runtime behaviour) by pinning the
//! adversarial package surface: path traversal, symlink /
//! non-file entries, quota boundaries, signature / header /
//! body tampering, capability diffs and the
//! install-disabled-by-default rule. Deterministic PRNG
//! fuzzing only — no network, no filesystem, no native code.

use std::collections::BTreeSet;

use aether_crypto::HybridSigningKeypair;
use aether_messaging::transfer_control::{PluginCapability, PluginManifest};
use aether_plugin::package::capability_diff;
use aether_plugin::sdk::{EXAMPLE_GUEST_RUST, EXAMPLE_MANIFEST_JSON, HOST_FUNCTIONS};
use aether_plugin::{
    ArchiveEntry, ArchiveEntryKind, ENTRY_MODULE_PATH, EventKind, HOST_API_VERSION,
    MAX_PACKAGE_BYTES, MAX_PACKAGE_FILE_BYTES, MAX_PACKAGE_FILES, MAX_PACKAGE_PATH_DEPTH,
    MAX_PACKAGE_PATH_LEN, MAX_PACKAGE_TOTAL_BYTES, PackageFile, PluginError, PluginEvent,
    PluginRegistry, PluginRegistryState, exfiltration_risk, extract_entries, sign_package,
    verify_package,
};
use zeroize::Zeroizing;

const ID: &str = "org.example.security";
/// Smallest bytes `sign_package` accepts as an entry module
/// (magic + version). Full module validation is wasmi's job
/// at run time; a malformed module traps and disables.
const WASM_STUB: &[u8] = b"\0asm\x01\0\0\0";

fn manifest(version: &str, capabilities: &[PluginCapability]) -> PluginManifest {
    PluginManifest {
        id: ID.into(),
        name: "Security Test".into(),
        version: version.into(),
        host_api_min: HOST_API_VERSION,
        host_api_max: HOST_API_VERSION,
        capabilities: capabilities.iter().copied().collect(),
        author_fingerprint_hex: String::new(),
    }
}

fn signed(
    keypair: &HybridSigningKeypair,
    version: &str,
    capabilities: &[PluginCapability],
) -> Vec<u8> {
    sign_package(
        manifest(version, capabilities),
        vec![PackageFile {
            path: ENTRY_MODULE_PATH.into(),
            bytes: WASM_STUB.to_vec(),
        }],
        keypair,
    )
    .unwrap()
}

fn registry() -> PluginRegistry {
    PluginRegistry::new(PluginRegistryState::default(), Zeroizing::new([9u8; 32]))
}

fn entry(path: &str, kind: ArchiveEntryKind) -> ArchiveEntry {
    ArchiveEntry {
        path: path.into(),
        kind,
        bytes: vec![1, 2, 3],
    }
}

/// xorshift64*: deterministic, seedable, no extra dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

// ----------------------------------------------------------------
// Strict extraction: traversal, absolute, symlink, controls
// ----------------------------------------------------------------

#[test]
fn extraction_refuses_every_escape_shape() {
    let evil = [
        "..",
        ".",
        "../plugin.wasm",
        "a/../plugin.wasm",
        "a/../../etc/passwd",
        "a/..",
        "./plugin.wasm",
        "a/./plugin.wasm",
        "/plugin.wasm",
        "//etc/passwd",
        "/",
        "a//plugin.wasm",
        "a/",
        "",
        "a\\plugin.wasm",
        "..\\plugin.wasm",
        "C:\\plugin.wasm",
        "a\0b",
        "a\nb",
        "a\tb",
        "a\rb",
        "a\u{7f}b",
        "a\u{1b}[31mb",
    ];
    for path in evil {
        assert!(
            extract_entries(vec![entry(path, ArchiveEntryKind::File)]).is_err(),
            "path must be refused: {path:?}"
        );
    }
    // Non-file kinds are refused even with a perfectly safe
    // path and empty payload: a symlink named like the entry
    // module must never be followed, a directory entry must
    // never create implicit structure.
    for kind in [
        ArchiveEntryKind::Symlink,
        ArchiveEntryKind::Directory,
        ArchiveEntryKind::Other,
    ] {
        for path in [ENTRY_MODULE_PATH, "assets/logo.png", "a"] {
            let mut e = entry(path, kind);
            e.bytes.clear();
            assert!(extract_entries(vec![e]).is_err(), "{kind:?} {path:?}");
        }
    }
}

#[test]
fn extraction_is_atomic_and_accepts_safe_lookalikes() {
    // One evil entry poisons the whole batch: no partial map
    // is ever handed back for a caller to half-install.
    let batch = vec![
        entry(ENTRY_MODULE_PATH, ArchiveEntryKind::File),
        entry("../escape", ArchiveEntryKind::File),
        entry("assets/ok.txt", ArchiveEntryKind::File),
    ];
    assert!(extract_entries(batch).is_err());

    // Names that merely resemble traversal are ordinary
    // relative files and stay accepted (pinning semantics so
    // a future tightening is a deliberate, visible change).
    let safe = [
        ENTRY_MODULE_PATH,
        ".hidden",
        "...",
        "..foo",
        "foo..",
        "a/.hidden/b.txt",
        "assets/icons/logo-2x.png",
        "a b/c_d-e.txt",
    ];
    let files = extract_entries(
        safe.iter()
            .map(|path| entry(path, ArchiveEntryKind::File))
            .collect(),
    )
    .unwrap();
    assert_eq!(files.len(), safe.len());

    // Exact duplicates refused regardless of content.
    assert!(
        extract_entries(vec![
            entry("a.txt", ArchiveEntryKind::File),
            entry("a.txt", ArchiveEntryKind::File),
        ])
        .is_err()
    );
    // Empty package extracts to an empty map; the entry-module
    // requirement is enforced by sign/verify, not extraction.
    assert!(extract_entries(Vec::new()).unwrap().is_empty());
}

#[test]
fn extraction_path_fuzz_never_yields_an_escaping_key() {
    // Alphabet biased toward separators and dots so random
    // strings frequently form traversal attempts.
    let alphabet: &[u8] = b"ab./\\_-\x00\x1f";
    let mut rng = Rng(0xa37e_2026_1221_0001);
    let mut accepted = 0usize;
    for _ in 0..4000 {
        let len = rng.below(24);
        let path: String = (0..len)
            .map(|_| char::from(alphabet[rng.below(alphabet.len())]))
            .collect();
        let kind = match rng.below(4) {
            0 => ArchiveEntryKind::Symlink,
            1 => ArchiveEntryKind::Directory,
            2 => ArchiveEntryKind::Other,
            _ => ArchiveEntryKind::File,
        };
        if let Ok(files) = extract_entries(vec![entry(&path, kind)]) {
            accepted += 1;
            assert_eq!(kind, ArchiveEntryKind::File, "non-file accepted");
            for key in files.keys() {
                assert!(!key.starts_with('/'), "absolute key {key:?}");
                assert!(!key.contains('\\'), "backslash key {key:?}");
                assert!(!key.chars().any(char::is_control), "control {key:?}");
                assert!(key.len() <= MAX_PACKAGE_PATH_LEN);
                let components: Vec<&str> = key.split('/').collect();
                assert!(components.len() <= MAX_PACKAGE_PATH_DEPTH);
                for component in components {
                    assert!(
                        !component.is_empty() && component != "." && component != "..",
                        "escaping component in {key:?}"
                    );
                }
            }
        }
    }
    // The fuzz must actually reach the accept path, otherwise
    // the invariant above proves nothing.
    assert!(accepted > 50, "only {accepted} accepted paths");
}

// ----------------------------------------------------------------
// Quotas: exact boundaries, not just "big is refused"
// ----------------------------------------------------------------

#[test]
fn extraction_quota_boundaries_are_exact() {
    // File count: cap accepted, cap+1 refused as Limit.
    let at_cap: Vec<ArchiveEntry> = (0..MAX_PACKAGE_FILES)
        .map(|i| entry(&format!("f{i}.txt"), ArchiveEntryKind::File))
        .collect();
    assert_eq!(extract_entries(at_cap).unwrap().len(), MAX_PACKAGE_FILES);
    let over_cap: Vec<ArchiveEntry> = (0..=MAX_PACKAGE_FILES)
        .map(|i| entry(&format!("f{i}.txt"), ArchiveEntryKind::File))
        .collect();
    assert!(matches!(
        extract_entries(over_cap),
        Err(PluginError::Limit(_))
    ));

    // Path length and depth boundaries.
    let longest = "a".repeat(MAX_PACKAGE_PATH_LEN);
    assert!(extract_entries(vec![entry(&longest, ArchiveEntryKind::File)]).is_ok());
    let too_long = "a".repeat(MAX_PACKAGE_PATH_LEN + 1);
    assert!(extract_entries(vec![entry(&too_long, ArchiveEntryKind::File)]).is_err());
    let deepest = vec!["a"; MAX_PACKAGE_PATH_DEPTH].join("/");
    assert!(extract_entries(vec![entry(&deepest, ArchiveEntryKind::File)]).is_ok());
    let too_deep = vec!["a"; MAX_PACKAGE_PATH_DEPTH + 1].join("/");
    assert!(extract_entries(vec![entry(&too_deep, ArchiveEntryKind::File)]).is_err());
}

#[test]
fn extraction_byte_quotas_are_exact() {
    let file = |path: &str, len: usize| ArchiveEntry {
        path: path.into(),
        kind: ArchiveEntryKind::File,
        bytes: vec![0u8; len],
    };
    // Per-file: exactly at cap ok, one byte over is Limit.
    assert!(extract_entries(vec![file("a.bin", MAX_PACKAGE_FILE_BYTES)]).is_ok());
    assert!(matches!(
        extract_entries(vec![file("a.bin", MAX_PACKAGE_FILE_BYTES + 1)]),
        Err(PluginError::Limit(_))
    ));
    // Total: two max files exactly fill the total cap
    // (2 * 4 MiB == 8 MiB); one extra byte anywhere breaks it.
    assert_eq!(MAX_PACKAGE_TOTAL_BYTES, 2 * MAX_PACKAGE_FILE_BYTES);
    assert!(
        extract_entries(vec![
            file("a.bin", MAX_PACKAGE_FILE_BYTES),
            file("b.bin", MAX_PACKAGE_FILE_BYTES),
        ])
        .is_ok()
    );
    assert!(matches!(
        extract_entries(vec![
            file("a.bin", MAX_PACKAGE_FILE_BYTES),
            file("b.bin", MAX_PACKAGE_FILE_BYTES),
            file("c.bin", 1),
        ]),
        Err(PluginError::Limit(_))
    ));
    // Zero-byte files are legal and consume no quota.
    assert!(extract_entries(vec![file("empty.txt", 0)]).is_ok());
}

// ----------------------------------------------------------------
// Signing refuses what verification would refuse
// ----------------------------------------------------------------

#[test]
fn sign_package_refuses_unsafe_or_incomplete_packages() {
    let keypair = HybridSigningKeypair::generate();
    let caps = [PluginCapability::Prefs];
    let sign = |files: Vec<PackageFile>| sign_package(manifest("1.0.0", &caps), files, &keypair);
    let file = |path: &str, bytes: &[u8]| PackageFile {
        path: path.into(),
        bytes: bytes.to_vec(),
    };

    // Traversal / absolute entry paths never get signed.
    for path in ["../plugin.wasm", "/plugin.wasm", "a/../../plugin.wasm"] {
        assert!(sign(vec![file(path, WASM_STUB)]).is_err(), "{path}");
    }
    // Missing entry module, non-WASM entry, duplicate paths.
    assert!(sign(vec![file("readme.txt", b"hi")]).is_err());
    assert!(sign(vec![file(ENTRY_MODULE_PATH, b"not wasm at all")]).is_err());
    assert!(sign(vec![file(ENTRY_MODULE_PATH, b"\0asm")]).is_err());
    assert!(
        sign(vec![
            file(ENTRY_MODULE_PATH, WASM_STUB),
            file(ENTRY_MODULE_PATH, WASM_STUB),
        ])
        .is_err()
    );
    assert!(sign(Vec::new()).is_err());

    // Host-API range excluding this build, both directions.
    for (min, max) in [(HOST_API_VERSION + 1, HOST_API_VERSION + 2), (0, 0)] {
        let mut m = manifest("1.0.0", &caps);
        if min == 0 {
            // Range below the host only if host > 0; it is 1.
            m.host_api_min = 0;
            m.host_api_max = HOST_API_VERSION - 1;
        } else {
            m.host_api_min = min;
            m.host_api_max = max;
        }
        let result = sign_package(m, vec![file(ENTRY_MODULE_PATH, WASM_STUB)], &keypair);
        assert!(
            matches!(result, Err(PluginError::HostApi { .. })),
            "range {min}..={max}: {result:?}"
        );
    }

    // Malformed manifest id (uppercase / slash / empty).
    for id in ["", "Org.Example", "org/example", "org example"] {
        let mut m = manifest("1.0.0", &caps);
        m.id = id.into();
        assert!(
            sign_package(m, vec![file(ENTRY_MODULE_PATH, WASM_STUB)], &keypair).is_err(),
            "id {id:?}"
        );
    }
}

// ----------------------------------------------------------------
// Signature / container tampering
// ----------------------------------------------------------------

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap_or_else(|| panic!("needle not found: {:?}", String::from_utf8_lossy(needle)))
}

#[test]
fn tampering_with_signed_fields_fails_verification() {
    let keypair = HybridSigningKeypair::generate();
    let caps = [PluginCapability::ChatObserve, PluginCapability::ChatSend];
    let package = signed(&keypair, "1.0.0", &caps);
    let verified = verify_package(&package).unwrap();
    assert_eq!(verified.manifest().id, ID);
    assert_eq!(verified.entry_module(), WASM_STUB);
    assert_eq!(
        verified.manifest().author_fingerprint_hex,
        aether_crypto::fingerprint_hex(verified.author_public_key())
    );

    // Same-length edits inside the signed header: display
    // name, version, capability name, fingerprint, author key,
    // file hash and the signature itself. Every one must fail
    // — none of these fields can be swapped independently.
    let fingerprint = verified.manifest().author_fingerprint_hex.clone();
    let edits: Vec<(usize, u8)> = vec![
        (find(&package, b"Security Test"), b'X'),
        (find(&package, b"\"1.0.0\"") + 1, b'9'),
        (find(&package, b"chat_send"), b'X'),
        (find(&package, fingerprint.as_bytes()), b'0'),
        (find(&package, b"author_public_key_hex") + 25, b'0'),
        (find(&package, b"blake3_hex") + 14, b'0'),
        (find(&package, b"signature_hex") + 17, b'0'),
    ];
    for (index, replacement) in edits {
        let mut mutated = package.clone();
        if mutated[index] == replacement {
            mutated[index] = b'1';
        } else {
            mutated[index] = replacement;
        }
        assert!(
            verify_package(&mutated).is_err(),
            "edit at byte {index} ({:?}) must fail",
            char::from(package[index])
        );
    }

    // Body tamper: flip the last byte (inside plugin.wasm).
    let mut mutated = package.clone();
    *mutated.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        verify_package(&mutated),
        Err(PluginError::Verification(_))
    ));

    // Trailing garbage and every sampled truncation fail.
    let mut appended = package.clone();
    appended.push(0);
    assert!(verify_package(&appended).is_err());
    for len in (0..64).chain((64..package.len()).step_by(97)) {
        assert!(verify_package(&package[..len]).is_err(), "prefix {len}");
    }
    assert!(verify_package(&package[..package.len() - 1]).is_err());

    // Header-length field: huge, zero and off-by-one all fail
    // without panicking or allocating the claimed size.
    let magic_len = b"AETHER-PLUGIN-PACKAGE-V1\n".len();
    for claimed in [u32::MAX, 0, 1] {
        let mut mutated = package.clone();
        mutated[magic_len..magic_len + 4].copy_from_slice(&claimed.to_le_bytes());
        assert!(verify_package(&mutated).is_err(), "header_len {claimed}");
    }
    // Every magic byte matters.
    for index in 0..magic_len {
        let mut mutated = package.clone();
        mutated[index] ^= 0x20;
        assert!(verify_package(&mutated).is_err(), "magic byte {index}");
    }
    // Oversized container refused before parsing.
    assert!(matches!(
        verify_package(&vec![0u8; MAX_PACKAGE_BYTES + 1]),
        Err(PluginError::Limit(_))
    ));
}

#[test]
fn spliced_or_swapped_package_parts_fail() {
    let keypair = HybridSigningKeypair::generate();
    let other = HybridSigningKeypair::generate();
    // Two files of equal length so a body swap keeps every
    // length field valid and only the hashes can catch it.
    let asset = vec![0xabu8; WASM_STUB.len()];
    let package = sign_package(
        manifest("1.0.0", &[PluginCapability::Prefs]),
        vec![
            PackageFile {
                path: ENTRY_MODULE_PATH.into(),
                bytes: WASM_STUB.to_vec(),
            },
            PackageFile {
                path: "z-asset.bin".into(),
                bytes: asset,
            },
        ],
        &keypair,
    )
    .unwrap();
    verify_package(&package).unwrap();
    let mut swapped = package.clone();
    let tail = swapped.len() - 2 * WASM_STUB.len();
    let (first, second) = swapped[tail..].split_at_mut(WASM_STUB.len());
    first.swap_with_slice(second);
    assert!(verify_package(&swapped).is_err(), "swapped file bodies");

    // Header of one author's package over another's body
    // (and vice versa) never verifies, even for the same id.
    let mine = signed(&keypair, "1.0.0", &[PluginCapability::Prefs]);
    let theirs = signed(&other, "1.0.0", &[PluginCapability::ChatSend]);
    for cut in [mine.len() / 4, mine.len() / 3, mine.len() / 2] {
        let mut spliced = mine[..cut].to_vec();
        spliced.extend_from_slice(&theirs[cut.min(theirs.len())..]);
        assert!(verify_package(&spliced).is_err(), "splice at {cut}");
    }
    // The foreign package is valid on its own — author pinning
    // at install (tested below) is what keeps it out.
    verify_package(&theirs).unwrap();
}

#[test]
fn package_mutation_fuzz_never_verifies_or_panics() {
    let keypair = HybridSigningKeypair::generate();
    let package = signed(
        &keypair,
        "1.0.0",
        &[PluginCapability::ChatObserve, PluginCapability::Prefs],
    );
    let mut rng = Rng(0x5eed_2026_1221_0002);
    // Masks exclude 0x20 (ASCII case flip): upper-casing a hex
    // digit of the signature encoding denotes the same
    // signature bytes and is the one semantically-neutral
    // mutation; everything else must break verification.
    let masks = [0x01u8, 0x5a, 0xff, 0x80];
    for round in 0..600 {
        let mut mutated = package.clone();
        let flips = 1 + rng.below(4);
        for _ in 0..flips {
            let index = rng.below(mutated.len());
            mutated[index] ^= masks[rng.below(masks.len())];
        }
        if mutated == package {
            continue;
        }
        assert!(verify_package(&mutated).is_err(), "round {round}");
    }
    // Pure garbage, with and without a forged magic prefix.
    for round in 0..200 {
        let len = rng.below(512);
        let mut garbage: Vec<u8> = (0..len)
            .map(|_| u8::try_from(rng.next() & 0xff).unwrap())
            .collect();
        if round % 2 == 0 && garbage.len() > 32 {
            garbage[..25].copy_from_slice(b"AETHER-PLUGIN-PACKAGE-V1\n");
        }
        assert!(verify_package(&garbage).is_err(), "garbage {round}");
    }
}

// ----------------------------------------------------------------
// Capability diff
// ----------------------------------------------------------------

#[test]
fn capability_diff_matrix_is_exact() {
    use PluginCapability as Cap;
    let set = |caps: &[Cap]| caps.iter().copied().collect::<BTreeSet<_>>();

    // Fresh install: everything declared is "added".
    let diff = capability_diff(None, &set(&[Cap::Prefs, Cap::ChatSend]));
    assert_eq!(diff.added, set(&[Cap::Prefs, Cap::ChatSend]));
    assert!(diff.removed.is_empty());

    // Identical, empty-to-empty, add-only, remove-only, swap.
    let same = capability_diff(Some(&set(&[Cap::Prefs])), &set(&[Cap::Prefs]));
    assert!(same.added.is_empty() && same.removed.is_empty());
    let empty = capability_diff(Some(&set(&[])), &set(&[]));
    assert!(empty.added.is_empty() && empty.removed.is_empty());
    let added = capability_diff(Some(&set(&[Cap::Prefs])), &set(&[Cap::Prefs, Cap::Storage]));
    assert_eq!(added.added, set(&[Cap::Storage]));
    assert!(added.removed.is_empty());
    let removed = capability_diff(Some(&set(&[Cap::Prefs, Cap::Storage])), &set(&[Cap::Prefs]));
    assert!(removed.added.is_empty());
    assert_eq!(removed.removed, set(&[Cap::Storage]));
    let swapped = capability_diff(
        Some(&set(&[Cap::ChatObserve, Cap::Prefs])),
        &set(&[Cap::ChatSend, Cap::Prefs]),
    );
    assert_eq!(swapped.added, set(&[Cap::ChatSend]));
    assert_eq!(swapped.removed, set(&[Cap::ChatObserve]));

    // Exfiltration pair is exactly observe+send.
    assert!(exfiltration_risk(&set(&[Cap::ChatObserve, Cap::ChatSend])));
    assert!(!exfiltration_risk(&set(&[Cap::ChatObserve])));
    assert!(!exfiltration_risk(&set(&[Cap::ChatSend, Cap::Prefs])));
    assert!(!exfiltration_risk(&set(&[])));
}

// ----------------------------------------------------------------
// Install-disabled default and failed-install atomicity
// ----------------------------------------------------------------

#[test]
fn preview_installs_nothing_and_install_starts_disabled_ungranted() {
    let keypair = HybridSigningKeypair::generate();
    let caps = [PluginCapability::ChatObserve, PluginCapability::ChatSend];
    let package = signed(&keypair, "1.0.0", &caps);
    let mut registry = registry();

    let preview = registry.preview(&package).unwrap();
    assert!(!preview.is_upgrade && !preview.author_changed);
    assert!(preview.exfiltration_warning);
    assert_eq!(preview.capability_diff.added.len(), 2);
    assert!(preview.capability_diff.removed.is_empty());
    // Preview is pure: nothing installed, nothing audited.
    assert!(registry.get(ID).is_none());
    assert!(registry.installed().is_empty());
    assert!(registry.audit().is_empty());

    registry.install(&package, false, 1_000).unwrap();
    let installed = registry.get(ID).unwrap();
    assert!(!installed.enabled, "install must start disabled");
    assert!(installed.grants.is_empty(), "no grants at install");
    assert!(installed.storage.is_empty() && installed.prefs.is_empty());
    assert_eq!(installed.revocation_epoch, 0);
    assert!(installed.exfiltration_warning());

    // Disabled means no event kind runs, invoke included.
    for kind in [
        EventKind::Invoke,
        EventKind::Observe,
        EventKind::Compose,
        EventKind::UiPanel,
    ] {
        let event = PluginEvent {
            kind,
            conversation: Some("chat-1".into()),
            payload: Vec::new(),
        };
        assert!(
            matches!(
                registry.run_event(ID, &event, 1_000),
                Err(PluginError::Denied(_))
            ),
            "{kind:?} ran while disabled"
        );
    }
    // Enabling alone still grants nothing: observe is denied
    // until the user grants it for that conversation.
    registry.set_enabled(ID, true, 1_000).unwrap();
    let observe = PluginEvent {
        kind: EventKind::Observe,
        conversation: Some("chat-1".into()),
        payload: b"hi".to_vec(),
    };
    assert!(matches!(
        registry.run_event(ID, &observe, 1_000),
        Err(PluginError::Denied(_))
    ));
}

#[test]
fn failed_installs_leave_registry_untouched() {
    let keypair = HybridSigningKeypair::generate();
    let other = HybridSigningKeypair::generate();
    let v1 = signed(&keypair, "1.0.0", &[PluginCapability::Prefs]);
    let mut registry = registry();
    registry.install(&v1, false, 1_000).unwrap();
    registry.set_enabled(ID, true, 1_000).unwrap();
    registry
        .grant(ID, PluginCapability::Prefs, None, None, 1_000)
        .unwrap();
    let audit_len = registry.audit().len();

    // Tampered package: refused, original stays enabled+granted.
    let mut tampered = signed(&keypair, "2.0.0", &[PluginCapability::Prefs]);
    *tampered.last_mut().unwrap() ^= 0x01;
    assert!(registry.install(&tampered, true, 2_000).is_err());

    // Author change: refused even with diff confirmation.
    let foreign = signed(&other, "2.0.0", &[PluginCapability::Prefs]);
    assert!(matches!(
        registry.install(&foreign, true, 2_000),
        Err(PluginError::AuthorChanged(_))
    ));

    // Added capability without confirmation: refused.
    let v2 = signed(
        &keypair,
        "2.0.0",
        &[PluginCapability::Prefs, PluginCapability::ChatSend],
    );
    assert!(matches!(
        registry.install(&v2, false, 2_000),
        Err(PluginError::CapabilityDiffUnconfirmed)
    ));

    let installed = registry.get(ID).unwrap();
    assert!(installed.enabled, "failed installs must not disable");
    assert_eq!(installed.manifest.version, "1.0.0");
    assert_eq!(installed.grants.len(), 1);
    assert_eq!(registry.audit().len(), audit_len);
}

#[test]
fn upgrade_removing_capabilities_needs_no_confirmation_and_prunes_grants() {
    let keypair = HybridSigningKeypair::generate();
    let v1 = signed(
        &keypair,
        "1.0.0",
        &[PluginCapability::Prefs, PluginCapability::Storage],
    );
    let mut registry = registry();
    registry.install(&v1, false, 1_000).unwrap();
    registry.set_enabled(ID, true, 1_000).unwrap();
    for cap in [PluginCapability::Prefs, PluginCapability::Storage] {
        registry.grant(ID, cap, None, None, 1_000).unwrap();
    }

    // v2 drops Storage: preview shows the removal, install
    // without confirmation succeeds (only additions gate),
    // the dropped grant is pruned, the kept grant survives,
    // and the plugin is re-disabled.
    let v2 = signed(&keypair, "2.0.0", &[PluginCapability::Prefs]);
    let preview = registry.preview(&v2).unwrap();
    assert!(preview.is_upgrade && !preview.author_changed);
    assert!(preview.capability_diff.added.is_empty());
    assert_eq!(
        preview.capability_diff.removed,
        BTreeSet::from([PluginCapability::Storage])
    );
    registry.install(&v2, false, 2_000).unwrap();
    let installed = registry.get(ID).unwrap();
    assert!(!installed.enabled, "upgrade re-disables");
    assert_eq!(installed.grants.len(), 1);
    assert_eq!(installed.grants[0].capability, PluginCapability::Prefs);

    // Reinstalling the identical package is an upgrade to the
    // same version: allowed, and it also re-disables.
    registry.set_enabled(ID, true, 3_000).unwrap();
    registry.install(&v2, false, 3_000).unwrap();
    assert!(!registry.get(ID).unwrap().enabled);
}

// ----------------------------------------------------------------
// Guest SDK surface consistency (doc drift guard)
// ----------------------------------------------------------------

#[test]
fn sdk_table_covers_every_capability_except_observe() {
    // Every capability variant, listed explicitly: adding a
    // variant without updating the SDK table + guest doc
    // fails here first.
    let all = [
        PluginCapability::ComposeTransform,
        PluginCapability::ChatObserve,
        PluginCapability::ChatSend,
        PluginCapability::DisplayTransform,
        PluginCapability::MediaAudio,
        PluginCapability::MediaVideo,
        PluginCapability::Prefs,
        PluginCapability::Storage,
        PluginCapability::UiPanel,
    ];
    let mut names = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for (name, capability) in HOST_FUNCTIONS {
        assert!(names.insert(*name), "duplicate host function {name}");
        // No ambient-authority imports may ever appear.
        for banned in ["socket", "file", "http", "key", "clock", "random", "env"] {
            assert!(!name.contains(banned), "host function {name} ~ {banned}");
        }
        if let Some(capability) = capability {
            covered.insert(*capability);
        }
    }
    // ChatObserve is event-delivered, so it has no host
    // function; every other capability has at least one.
    for capability in all {
        assert_eq!(
            covered.contains(&capability),
            capability != PluginCapability::ChatObserve,
            "{capability:?} SDK coverage"
        );
    }
    // Exactly one capability-free function: the bounded log.
    let free: Vec<&str> = HOST_FUNCTIONS
        .iter()
        .filter(|(_, cap)| cap.is_none())
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(free, ["log"]);
}

#[test]
fn sdk_example_manifest_and_guest_are_consistent() {
    let manifest: PluginManifest = serde_json::from_str(EXAMPLE_MANIFEST_JSON).unwrap();
    manifest.validate().unwrap();
    assert!(
        (manifest.host_api_min..=manifest.host_api_max).contains(&HOST_API_VERSION),
        "example manifest must target this host API"
    );
    // Every capability the example declares has a host
    // function in the table (or is event-delivered observe).
    for capability in &manifest.capabilities {
        assert!(
            *capability == PluginCapability::ChatObserve
                || HOST_FUNCTIONS
                    .iter()
                    .any(|(_, cap)| *cap == Some(*capability)),
            "example declares {capability:?} with no host function"
        );
    }
    assert!(EXAMPLE_GUEST_RUST.contains("on_event"));
    assert!(EXAMPLE_GUEST_RUST.contains("wasm_import_module = \"aether\""));
    for banned in ["std::net", "std::fs", "TcpStream", "File::"] {
        assert!(
            !EXAMPLE_GUEST_RUST.contains(banned),
            "example uses {banned}"
        );
    }
}

#[test]
fn published_limits_match_the_guest_sdk_doc() {
    // Exact values stated in docs/audit/plugin-guest-sdk.md;
    // changing a cap without updating the doc fails here.
    assert_eq!(HOST_API_VERSION, 1);
    assert_eq!(ENTRY_MODULE_PATH, "plugin.wasm");
    assert_eq!(MAX_PACKAGE_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_PACKAGE_TOTAL_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_PACKAGE_FILE_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_PACKAGE_FILES, 64);
    assert_eq!(MAX_PACKAGE_PATH_LEN, 256);
    assert_eq!(MAX_PACKAGE_PATH_DEPTH, 8);
    assert_eq!(aether_plugin::RUN_FUEL, 2_000_000);
    assert_eq!(aether_plugin::MAX_MEMORY_BYTES, 8 * 1024 * 1024);
    assert_eq!(aether_plugin::MAX_TABLE_ELEMENTS, 4096);
    assert_eq!(aether_plugin::MAX_EVENT_BYTES, 64 * 1024);
    assert_eq!(aether_plugin::MAX_OUTPUT_BYTES, 64 * 1024);
    assert_eq!(aether_plugin::MAX_HOST_CALLS_PER_RUN, 256);
    assert_eq!(aether_plugin::MAX_SENDS_PER_RUN, 4);
    assert_eq!(aether_plugin::MAX_SEND_TEXT_BYTES, 8 * 1024);
    assert_eq!(aether_plugin::MAX_STORAGE_BYTES, 1024 * 1024);
    assert_eq!(aether_plugin::MAX_PREFS_BYTES, 64 * 1024);
    assert_eq!(aether_plugin::EVENT_PAYLOAD_OFFSET, 4096);
}
