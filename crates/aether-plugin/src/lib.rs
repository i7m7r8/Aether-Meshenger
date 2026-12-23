//! slice14: sandboxed WASM plugins — signed packages,
//! capability grants and a fuel/memory-capped wasmi runtime.
//!
//! Security model (clean-room, no native in-process plugins):
//! - The only code a plugin can run is a WebAssembly module
//!   inside wasmi (pure-Rust interpreter, no JIT, no native
//!   code). There is deliberately no network, filesystem, key
//!   or account capability to declare or grant (see
//!   `aether_messaging::transfer_control::PluginCapability`).
//! - A package is signed as one unit: manifest, per-file
//!   BLAKE3 hashes, author public key and host-API range are
//!   covered by one hybrid (Ed25519 + ML-DSA-65) signature.
//!   The author fingerprint in the manifest must equal
//!   `BLAKE3(author_public_key)` and is pinned at install;
//!   an author change is a different plugin, never an upgrade.
//! - Install is verify -> preview (fingerprint + capability
//!   diff + exfiltration warning) -> install DISABLED. The
//!   user then enables and grants per conversation. Nothing
//!   runs on install, and an upgrade re-disables the plugin
//!   and never auto-grants newly declared capabilities.
//! - Every host function re-checks, on every call, the
//!   plugin id + author fingerprint identity bound at load
//!   and `PluginGrantBook::allows` for its capability (send,
//!   edit and observe share the same gate), plus grant
//!   expiry and the revocation epoch. Host functions for
//!   ungranted capabilities are not even defined in the
//!   linker, so importing one fails instantiation.
//! - Runs are bounded: fuel, linear memory, table size,
//!   instance/memory/table counts, host-call count, sends
//!   per run, output bytes, storage/prefs quotas and input
//!   size all have hard caps. A trap (including out of fuel)
//!   disables the plugin and is audit-logged; it never
//!   crashes or wedges the app.
//! - Per-plugin storage and preferences are AEAD-encrypted
//!   under a key derived from the host master key, plugin id
//!   and author fingerprint. Values are never logged or
//!   audit-logged. Uninstall deletes the package, grants,
//!   storage and preferences.
//! - The audit log records grants, sends, edits, observed
//!   deliveries, denials and traps with plugin id + author
//!   fingerprint — never message or preference content.
//!   Plugin-sent/edited content is returned to the caller
//!   with attribution the UI must display.

pub mod package;
pub mod registry;
pub mod runtime;
pub mod sdk;

pub use package::{
    ArchiveEntry, ArchiveEntryKind, CapabilityDiff, InstallPreview, PackageFile, SignedPackage,
    extract_entries, sign_package, verify_package,
};
pub use registry::{
    AuditEntry, AuditKind, GrantRecord, InstalledPlugin, PluginAttribution, PluginRegistry,
    PluginRegistryState, exfiltration_risk,
};
pub use runtime::{EventKind, PluginEvent, RunOutcome, SentMessage};

/// Host plugin API version implemented by this build. A
/// package whose manifest range does not contain it is
/// refused at verify time, before any preview is shown.
pub const HOST_API_VERSION: u32 = 1;
/// Largest signed package accepted (bytes).
pub const MAX_PACKAGE_BYTES: usize = 8 * 1024 * 1024;
/// Largest file count in one package.
pub const MAX_PACKAGE_FILES: usize = 64;
/// Largest single file in one package (bytes).
pub const MAX_PACKAGE_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Largest total unpacked size of one package (bytes).
pub const MAX_PACKAGE_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Longest path inside a package (bytes).
pub const MAX_PACKAGE_PATH_LEN: usize = 256;
/// Deepest path inside a package (components).
pub const MAX_PACKAGE_PATH_DEPTH: usize = 8;
/// Entry module every package must contain.
pub const ENTRY_MODULE_PATH: &str = "plugin.wasm";
/// Fuel granted to one plugin run.
pub const RUN_FUEL: u64 = 2_000_000;
/// Largest linear memory one plugin instance may grow to.
pub const MAX_MEMORY_BYTES: usize = 8 * 1024 * 1024;
/// Largest table size (elements) for one instance.
pub const MAX_TABLE_ELEMENTS: usize = 4096;
/// Largest event payload handed to a plugin (bytes).
pub const MAX_EVENT_BYTES: usize = 64 * 1024;
/// Largest total host-visible output of one run (bytes):
/// compose/display/panel results, media frames and logs.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Most host calls one run may make.
pub const MAX_HOST_CALLS_PER_RUN: u32 = 256;
/// Most messages one run may send or edit.
pub const MAX_SENDS_PER_RUN: u32 = 4;
/// Longest plugin-sent/edited message text (bytes).
pub const MAX_SEND_TEXT_BYTES: usize = 8 * 1024;
/// Per-plugin encrypted storage quota (plaintext bytes).
pub const MAX_STORAGE_BYTES: usize = 1024 * 1024;
/// Per-plugin encrypted preferences quota (plaintext bytes).
pub const MAX_PREFS_BYTES: usize = 64 * 1024;
/// Longest storage/prefs key (bytes).
pub const MAX_KV_KEY_BYTES: usize = 128;
/// Longest storage/prefs value (bytes).
pub const MAX_KV_VALUE_BYTES: usize = 64 * 1024;
/// Audit entries retained (oldest dropped).
pub const MAX_AUDIT_ENTRIES: usize = 512;
/// Guest memory offset where the host writes the event
/// payload; the first page is reserved so a null-ish guest
/// pointer can never alias host-written input.
pub const EVENT_PAYLOAD_OFFSET: u32 = 4096;

/// Errors from package verification, the registry and runs.
/// Messages never contain message/preference content.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PluginError {
    /// Malformed package/manifest/archive entry.
    #[error("invalid plugin package: {0}")]
    Invalid(String),
    /// Signature, hash or fingerprint verification failed.
    #[error("plugin verification failed: {0}")]
    Verification(String),
    /// Manifest host-API range excludes this build.
    #[error("plugin needs host API {min}..={max}, this build is {host}")]
    HostApi {
        /// Manifest minimum.
        min: u32,
        /// Manifest maximum.
        max: u32,
        /// This build's API version.
        host: u32,
    },
    /// No installed plugin with that id.
    #[error("plugin not installed: {0}")]
    NotInstalled(String),
    /// Same id, different author: a new plugin, not an upgrade.
    #[error("author changed for {0}: uninstall first, then install as a new plugin")]
    AuthorChanged(String),
    /// Upgrade adds capabilities the user has not confirmed.
    #[error("upgrade adds capabilities; explicit confirmation required")]
    CapabilityDiffUnconfirmed,
    /// Upgrade would move to an older version.
    #[error("downgrade refused: {installed} -> {offered}")]
    Downgrade {
        /// Installed version.
        installed: String,
        /// Offered version.
        offered: String,
    },
    /// Capability not declared, not granted, expired, revoked
    /// or the plugin is disabled.
    #[error("capability denied: {0}")]
    Denied(String),
    /// A hard cap (fuel is reported as a trap instead).
    #[error("plugin limit exceeded: {0}")]
    Limit(String),
    /// The guest trapped; the plugin has been disabled.
    #[error("plugin trapped and was disabled: {0}")]
    Trapped(String),
    /// Host-side failure (crypto/storage encoding).
    #[error("plugin host error: {0}")]
    Host(String),
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, PluginError>;

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn hex_decode(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(PluginError::Invalid("odd-length hex".into()));
    }
    let nibble = |b: u8| -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(PluginError::Invalid("non-hex character".into())),
        }
    };
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}
