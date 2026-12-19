//! Delta / in-app update client glue.
//!
//! The production implementation lives in
//! [`aether_push::update`]: GitHub Releases check, `aether-update.json`
//! manifest validation, AEDLT001 delta apply with full-download
//! fallback, and fail-closed SHA-256 + signing-cert verification.
//! This module re-exports it for the app layer; the Android install
//! intent (user-confirmed, `REQUEST_INSTALL_PACKAGES`) is wired from
//! the settings UI.

pub use aether_push::update::{
    apk_cert_sha256_fingerprints, apply_delta, sha256_hex, verify_apk, DeltaAsset, InstalledApp,
    UpdateAsset, UpdateClient, UpdateError, UpdateManifest, UpdateOffer, DELTA_MAGIC,
    GITHUB_API_BASE, MAX_APK_BYTES, MAX_MANIFEST_BYTES, UPDATE_MANIFEST_NAME,
};
