//! Delta / in-app update: check, verify, apply, install.
//!
//! Drop-in target: `crates/aether-app/src/update.rs` (+ UI wiring).
//! Std-only decision core (tests standalone); network/IO glue uses
//! crates already in the tree: `reqwest` (aether-push), `sha2`,
//! `blake3`, ed25519 (aether-crypto) — no new TLS stack.
//!
//! Today: NOTHING exists (no update check, no GitHub-release fetch,
//! no REQUEST_INSTALL_PACKAGES, no FileProvider install intent use
//! for APKs). Aether-Kotlin had GitHub delta update + in-app install;
//! this is the Rust parity design.
//!
//! Flow (Android):
//! 1. GET https://api.github.com/repos/<owner>/<repo>/releases/latest
//!    (unauthenticated; respect 403/429 = stop, show "check later").
//! 2. Pick asset: prefer `*.delta` (bsdiff-style patch vs installed
//!    APK hash) only if `base_sha256` matches the installed APK;
//!    else full `*-arm64.apk`. Never apply a delta to a wrong base.
//! 3. Verify BEFORE install: SHA-256 of final APK == release
//!    manifest hash AND manifest signed by the pinned release key
//!    (verify in glue with aether-crypto; this core checks the
//!    decision logic + hash equality). Android also enforces same
//!    signing cert on update — a mismatch fails install, surface it.
//! 4. Install via FileProvider URI + ACTION_VIEW
//!    application/vnd.android.package-archive, permission
//!    REQUEST_INSTALL_PACKAGES + user grant (canRequestPackageInstalls).
//!    No silent install is possible/allowed for a normal app.
//! Delta format choice: `bsdiff`/`zstd --patch-from` style binary
//! diff is glue (add one pure-Rust crate, e.g. `qbsdiff`, evaluate
//! licence/MSRV at integration); this core never trusts the patch —
//! only the verified final hash matters, so a bad patch = full
//! download fallback, never a corrupt install.

/// Parsed `vMAJOR.MINOR.PATCH` (pre-release suffix ignored for order,
/// but a pre-release never auto-updates a stable install).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

pub fn parse_version(tag: &str) -> Option<(Version, bool)> {
    let t = tag.trim().trim_start_matches('v');
    let (core, pre) = match t.split_once('-') {
        Some((c, _)) => (c, true),
        None => (t, false),
    };
    let mut it = core.split('.');
    let v = Version(
        it.next()?.parse().ok()?,
        it.next().unwrap_or("0").parse().ok()?,
        it.next().unwrap_or("0").parse().ok()?,
    );
    Some((v, pre))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 from the signed release manifest.
    pub sha256_hex: String,
    /// For delta assets: SHA-256 of the APK it patches FROM.
    pub base_sha256_hex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateDecision {
    UpToDate,
    /// Download this delta, apply to installed APK, verify final hash.
    Delta {
        asset: ReleaseAsset,
        final_sha256_hex: String,
    },
    /// Download the full APK asset.
    Full {
        asset: ReleaseAsset,
    },
    /// Cannot decide safely; show reason, do not download.
    Blocked(&'static str),
}

fn is_apk_for_abi(name: &str, abi: &str) -> bool {
    name.ends_with(".apk") && (name.contains(abi) || !name.contains("arm") && !name.contains("x86"))
}

/// Decide update path. `installed_sha256_hex` = hash of the APK file
/// currently installed (PackageManager sourceDir, hashed in glue).
pub fn decide(
    current_tag: &str,
    release: &Release,
    abi: &str, // e.g. "arm64-v8a"
    installed_sha256_hex: &str,
    allow_prerelease: bool,
) -> UpdateDecision {
    let Some((current, _)) = parse_version(current_tag) else {
        return UpdateDecision::Blocked("current version unparseable");
    };
    let Some((latest, is_pre)) = parse_version(&release.tag) else {
        return UpdateDecision::Blocked("release tag unparseable");
    };
    if is_pre && !allow_prerelease {
        return UpdateDecision::UpToDate;
    }
    if latest <= current {
        return UpdateDecision::UpToDate;
    }
    let full = release.assets.iter().find(|a| is_apk_for_abi(&a.name, abi));
    // Delta only when its base is exactly our installed APK and the
    // full asset exists to verify the result against.
    if let Some(full) = full {
        if let Some(delta) = release.assets.iter().find(|a| {
            a.name.ends_with(".delta")
                && a.base_sha256_hex.as_deref() == Some(installed_sha256_hex)
                && a.size_bytes < full.size_bytes
        }) {
            return UpdateDecision::Delta {
                asset: delta.clone(),
                final_sha256_hex: full.sha256_hex.clone(),
            };
        }
        return UpdateDecision::Full {
            asset: full.clone(),
        };
    }
    UpdateDecision::Blocked("no APK asset for this device")
}

/// Final gate before handing the APK to Android's installer.
/// Glue computes `actual_sha256_hex`; signature check of the
/// manifest itself happens in glue before `decide` is trusted.
pub fn verify_final_apk(expected_sha256_hex: &str, actual_sha256_hex: &str) -> bool {
    !expected_sha256_hex.is_empty() && expected_sha256_hex.eq_ignore_ascii_case(actual_sha256_hex)
}

/// Bytes saved by delta vs full (for honest UI: "12 MB instead of 47 MB").
pub fn saved_bytes(full: &ReleaseAsset, delta: &ReleaseAsset) -> u64 {
    full.size_bytes.saturating_sub(delta.size_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> Release {
        Release {
            tag: "v1.2.0".into(),
            assets: vec![
                ReleaseAsset {
                    name: "aether-arm64-v8a.apk".into(),
                    url: "https://example.invalid/a.apk".into(),
                    size_bytes: 47_000_000,
                    sha256_hex: "ff".repeat(32),
                    base_sha256_hex: None,
                },
                ReleaseAsset {
                    name: "aether-1.1.0-to-1.2.0.delta".into(),
                    url: "https://example.invalid/a.delta".into(),
                    size_bytes: 5_000_000,
                    sha256_hex: "ee".repeat(32),
                    base_sha256_hex: Some("aa".repeat(32)),
                },
            ],
        }
    }

    #[test]
    fn delta_only_for_exact_base() {
        let r = release();
        assert!(matches!(
            decide("v1.1.0", &r, "arm64-v8a", &"aa".repeat(32), false),
            UpdateDecision::Delta { .. }
        ));
        // Wrong base -> full APK, never a misapplied patch.
        assert!(matches!(
            decide("v1.1.0", &r, "arm64-v8a", &"bb".repeat(32), false),
            UpdateDecision::Full { .. }
        ));
    }

    #[test]
    fn no_downgrade_no_prerelease_by_default() {
        let r = release();
        assert_eq!(
            decide("v1.2.0", &r, "arm64-v8a", "", false),
            UpdateDecision::UpToDate
        );
        let mut pre = release();
        pre.tag = "v1.3.0-beta.1".into();
        assert_eq!(
            decide("v1.2.0", &pre, "arm64-v8a", "", false),
            UpdateDecision::UpToDate
        );
        assert!(verify_final_apk("AB", "ab"));
        assert!(!verify_final_apk("", ""));
    }
}
