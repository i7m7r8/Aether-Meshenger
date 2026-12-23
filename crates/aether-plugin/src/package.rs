//! slice14: signed plugin package format and strict archive
//! extraction.
//!
//! Container (all integers little-endian):
//! `magic "AETHER-PLUGIN-PACKAGE-V1\n" || header_len u32 ||
//! header JSON || file bytes concatenated in header order`.
//! The header carries the manifest, the author public key,
//! per-file `{path, len, blake3_hex}` and one hybrid
//! signature over the canonical JSON of
//! `{manifest, author_public_key_hex, files}` with a domain
//! tag, so manifest, hashes, author fingerprint (bound to
//! the public key), host-API range and capabilities are
//! signed together — none can be swapped independently.
//!
//! Extraction is strict and quota-bounded: absolute paths,
//! `..`/`.` components, backslashes, control characters,
//! duplicate paths, symlinks (and any non-file entry),
//! over-long/deep paths and quota overruns are all refused
//! before any byte is handed to the runtime. Nothing is
//! written to disk by this crate; files live in memory and,
//! once installed, inside the app's encrypted store.

use std::collections::{BTreeMap, BTreeSet};

use aether_crypto::{
    HybridSignature, HybridSigningKeypair, HybridVerifyingKey, blake3_hex, fingerprint_hex,
};
use aether_messaging::transfer_control::{PluginCapability, PluginManifest};
use serde::{Deserialize, Serialize};

use crate::{
    ENTRY_MODULE_PATH, HOST_API_VERSION, MAX_PACKAGE_BYTES, MAX_PACKAGE_FILE_BYTES,
    MAX_PACKAGE_FILES, MAX_PACKAGE_PATH_DEPTH, MAX_PACKAGE_PATH_LEN, MAX_PACKAGE_TOTAL_BYTES,
    PluginError, Result, hex_decode, hex_encode,
};

const MAGIC: &[u8] = b"AETHER-PLUGIN-PACKAGE-V1\n";
const SIGN_DOMAIN: &[u8] = b"aether plugin package v1\0";
const MAX_HEADER_BYTES: usize = 256 * 1024;

/// One file inside a package (or offered to the signer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageFile {
    /// Relative path inside the package.
    pub path: String,
    /// File contents.
    pub bytes: Vec<u8>,
}

/// Entry kind for generic archive extraction. Only regular
/// files are ever accepted into a plugin package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveEntryKind {
    /// Regular file.
    File,
    /// Symbolic link — always refused.
    Symlink,
    /// Directory entry — always refused (paths imply dirs).
    Directory,
    /// Anything else (device, fifo, hardlink…) — refused.
    Other,
}

/// One archive entry offered to [`extract_entries`].
#[derive(Clone, Debug)]
pub struct ArchiveEntry {
    /// Entry path as stored in the archive.
    pub path: String,
    /// Entry kind as stored in the archive.
    pub kind: ArchiveEntryKind,
    /// Entry contents (files only).
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileHeader {
    path: String,
    len: u64,
    blake3_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignedHeader {
    manifest: PluginManifest,
    author_public_key_hex: String,
    files: Vec<FileHeader>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PackageHeader {
    signed: SignedHeader,
    signature_hex: String,
}

/// A verified package: signature, hashes, fingerprint and
/// host-API range have all checked out. Constructing one
/// outside [`verify_package`]/[`sign_package`] is impossible.
#[derive(Clone, Debug)]
pub struct SignedPackage {
    manifest: PluginManifest,
    author_public_key: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
    package_blake3_hex: String,
}

impl SignedPackage {
    /// The signed manifest.
    #[must_use]
    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// Author public key bytes (hybrid Ed25519 + ML-DSA-65).
    #[must_use]
    pub fn author_public_key(&self) -> &[u8] {
        &self.author_public_key
    }

    /// BLAKE3 of the whole container, for pinning/audit.
    #[must_use]
    pub fn package_blake3_hex(&self) -> &str {
        &self.package_blake3_hex
    }

    /// The entry WASM module bytes.
    #[must_use]
    pub fn entry_module(&self) -> &[u8] {
        // verify_package/sign_package guarantee its presence.
        self.files.get(ENTRY_MODULE_PATH).map_or(&[], Vec::as_slice)
    }

    /// All files by path.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }
}

/// Capability change an install/upgrade would make, shown to
/// the user before anything is installed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityDiff {
    /// Capabilities the new manifest adds.
    pub added: BTreeSet<PluginCapability>,
    /// Capabilities the new manifest drops.
    pub removed: BTreeSet<PluginCapability>,
}

/// What the user reviews before confirming an install: who
/// signed it, what it wants, and how that differs from what
/// is already installed under the same id.
#[derive(Clone, Debug)]
pub struct InstallPreview {
    /// Verified manifest.
    pub manifest: PluginManifest,
    /// Author fingerprint to show (never silently trusted).
    pub author_fingerprint_hex: String,
    /// Capability diff vs the installed plugin, if any.
    pub capability_diff: CapabilityDiff,
    /// True when an installed plugin with this id exists.
    pub is_upgrade: bool,
    /// True when the id exists under a different author:
    /// this is a new plugin, not an upgrade, and installing
    /// it requires uninstalling the old one first.
    pub author_changed: bool,
    /// Declares both `ChatObserve` and `ChatSend`: observed
    /// content could be exfiltrated into a granted chat.
    /// The UI must warn before grant, not just install.
    pub exfiltration_warning: bool,
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > MAX_PACKAGE_PATH_LEN {
        return Err(PluginError::Invalid(format!("path length: {path:?}")));
    }
    if path.starts_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(PluginError::Invalid(format!("path not relative: {path:?}")));
    }
    if path.chars().any(char::is_control) {
        return Err(PluginError::Invalid(format!("path has controls: {path:?}")));
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.len() > MAX_PACKAGE_PATH_DEPTH {
        return Err(PluginError::Invalid(format!("path too deep: {path:?}")));
    }
    for component in components {
        if component.is_empty() || component == "." || component == ".." {
            return Err(PluginError::Invalid(format!(
                "path component refused: {path:?}"
            )));
        }
    }
    Ok(())
}

/// Strictly extract archive entries into a path -> bytes map.
///
/// # Errors
/// On any non-file entry (symlink/dir/other), unsafe or
/// duplicate path, or quota overrun (count, per-file, total).
pub fn extract_entries(entries: Vec<ArchiveEntry>) -> Result<BTreeMap<String, Vec<u8>>> {
    if entries.len() > MAX_PACKAGE_FILES {
        return Err(PluginError::Limit(format!(
            "{} files over the {MAX_PACKAGE_FILES} cap",
            entries.len()
        )));
    }
    let mut out = BTreeMap::new();
    let mut total = 0usize;
    for entry in entries {
        if entry.kind != ArchiveEntryKind::File {
            return Err(PluginError::Invalid(format!(
                "non-file archive entry refused: {:?}",
                entry.path
            )));
        }
        validate_path(&entry.path)?;
        if entry.bytes.len() > MAX_PACKAGE_FILE_BYTES {
            return Err(PluginError::Limit(format!(
                "file {:?} over the per-file cap",
                entry.path
            )));
        }
        total = total
            .checked_add(entry.bytes.len())
            .ok_or_else(|| PluginError::Limit("package size overflow".into()))?;
        if total > MAX_PACKAGE_TOTAL_BYTES {
            return Err(PluginError::Limit("package over the total cap".into()));
        }
        if out.insert(entry.path.clone(), entry.bytes).is_some() {
            return Err(PluginError::Invalid(format!(
                "duplicate path: {:?}",
                entry.path
            )));
        }
    }
    Ok(out)
}

fn check_manifest(manifest: &PluginManifest) -> Result<()> {
    manifest
        .validate()
        .map_err(|e| PluginError::Invalid(e.to_string()))?;
    if !(manifest.host_api_min..=manifest.host_api_max).contains(&HOST_API_VERSION) {
        return Err(PluginError::HostApi {
            min: manifest.host_api_min,
            max: manifest.host_api_max,
            host: HOST_API_VERSION,
        });
    }
    Ok(())
}

fn signed_bytes(header: &SignedHeader) -> Result<Vec<u8>> {
    let json =
        serde_json::to_vec(header).map_err(|e| PluginError::Host(format!("header encode: {e}")))?;
    let mut out = SIGN_DOMAIN.to_vec();
    out.extend_from_slice(&json);
    Ok(out)
}

/// Sign a package (author-side SDK helper). The manifest's
/// author fingerprint is set from `keypair`; the entry
/// module must be present and be a WASM binary.
///
/// # Errors
/// On an invalid manifest, unsafe paths, quota overruns or a
/// missing/non-WASM entry module.
pub fn sign_package(
    mut manifest: PluginManifest,
    files: Vec<PackageFile>,
    keypair: &HybridSigningKeypair,
) -> Result<Vec<u8>> {
    let public = keypair.verifying_key().to_bytes();
    manifest.author_fingerprint_hex = fingerprint_hex(&public);
    check_manifest(&manifest)?;
    let entries: Vec<ArchiveEntry> = files
        .into_iter()
        .map(|file| ArchiveEntry {
            path: file.path,
            kind: ArchiveEntryKind::File,
            bytes: file.bytes,
        })
        .collect();
    let files = extract_entries(entries)?;
    check_entry_module(&files)?;
    let signed = SignedHeader {
        manifest,
        author_public_key_hex: hex_encode(&public),
        files: files
            .iter()
            .map(|(path, bytes)| FileHeader {
                path: path.clone(),
                len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                blake3_hex: blake3_hex(bytes),
            })
            .collect(),
    };
    let signature = keypair.sign(&signed_bytes(&signed)?);
    let header = PackageHeader {
        signed,
        signature_hex: hex_encode(&signature.to_bytes()),
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| PluginError::Host(format!("header: {e}")))?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(
        &u32::try_from(header_json.len())
            .map_err(|_| PluginError::Limit("header too large".into()))?
            .to_le_bytes(),
    );
    out.extend_from_slice(&header_json);
    for bytes in files.values() {
        out.extend_from_slice(bytes);
    }
    if out.len() > MAX_PACKAGE_BYTES {
        return Err(PluginError::Limit("signed package over the cap".into()));
    }
    Ok(out)
}

fn check_entry_module(files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    let entry = files
        .get(ENTRY_MODULE_PATH)
        .ok_or_else(|| PluginError::Invalid(format!("missing {ENTRY_MODULE_PATH}")))?;
    if entry.len() < 8 || &entry[..4] != b"\0asm" {
        return Err(PluginError::Invalid(
            "entry module is not a WASM binary".into(),
        ));
    }
    Ok(())
}

/// Verify a package container end to end: size caps, strict
/// paths/quotas, per-file hashes, manifest validity,
/// host-API range, author fingerprint binding and the
/// hybrid signature over all of it together.
///
/// # Errors
/// On any malformation or verification failure. Callers must
/// show the preview and install disabled; verification alone
/// never enables or grants anything.
pub fn verify_package(bytes: &[u8]) -> Result<SignedPackage> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(PluginError::Limit("package over the size cap".into()));
    }
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| PluginError::Invalid("bad package magic".into()))?;
    let (len_bytes, rest) = rest
        .split_at_checked(4)
        .ok_or_else(|| PluginError::Invalid("truncated package".into()))?;
    let header_len = usize::try_from(u32::from_le_bytes(len_bytes.try_into().unwrap_or([0; 4])))
        .unwrap_or(usize::MAX);
    if header_len > MAX_HEADER_BYTES {
        return Err(PluginError::Limit("package header over the cap".into()));
    }
    let (header_json, mut body) = rest
        .split_at_checked(header_len)
        .ok_or_else(|| PluginError::Invalid("truncated package header".into()))?;
    let header: PackageHeader = serde_json::from_slice(header_json)
        .map_err(|e| PluginError::Invalid(format!("package header: {e}")))?;
    check_manifest(&header.signed.manifest)?;
    let author_public_key = hex_decode(&header.signed.author_public_key_hex)?;
    if !fingerprint_hex(&author_public_key)
        .eq_ignore_ascii_case(&header.signed.manifest.author_fingerprint_hex)
    {
        return Err(PluginError::Verification(
            "author fingerprint does not match the signing key".into(),
        ));
    }
    let public = HybridVerifyingKey::from_bytes(&author_public_key)
        .map_err(|e| PluginError::Verification(format!("author key: {e}")))?;
    let signature = HybridSignature::from_bytes(&hex_decode(&header.signature_hex)?)
        .map_err(|e| PluginError::Verification(format!("signature: {e}")))?;
    HybridSigningKeypair::verify(&public, &signed_bytes(&header.signed)?, &signature)
        .map_err(|e| PluginError::Verification(format!("signature: {e}")))?;
    if header.signed.files.len() > MAX_PACKAGE_FILES {
        return Err(PluginError::Limit("too many files".into()));
    }
    let mut entries = Vec::with_capacity(header.signed.files.len());
    for file in &header.signed.files {
        let len = usize::try_from(file.len)
            .map_err(|_| PluginError::Invalid("file length overflow".into()))?;
        let (contents, tail) = body
            .split_at_checked(len)
            .ok_or_else(|| PluginError::Invalid("truncated package body".into()))?;
        if blake3_hex(contents) != file.blake3_hex.to_ascii_lowercase() {
            return Err(PluginError::Verification(format!(
                "file hash mismatch: {:?}",
                file.path
            )));
        }
        entries.push(ArchiveEntry {
            path: file.path.clone(),
            kind: ArchiveEntryKind::File,
            bytes: contents.to_vec(),
        });
        body = tail;
    }
    if !body.is_empty() {
        return Err(PluginError::Invalid("trailing bytes after package".into()));
    }
    let files = extract_entries(entries)?;
    check_entry_module(&files)?;
    Ok(SignedPackage {
        manifest: header.signed.manifest,
        author_public_key,
        files,
        package_blake3_hex: blake3_hex(bytes),
    })
}

/// Diff two capability sets for the install preview.
#[must_use]
pub fn capability_diff(
    installed: Option<&BTreeSet<PluginCapability>>,
    offered: &BTreeSet<PluginCapability>,
) -> CapabilityDiff {
    match installed {
        None => CapabilityDiff {
            added: offered.clone(),
            removed: BTreeSet::new(),
        },
        Some(installed) => CapabilityDiff {
            added: offered.difference(installed).copied().collect(),
            removed: installed.difference(offered).copied().collect(),
        },
    }
}
