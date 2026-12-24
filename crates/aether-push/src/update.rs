//! Delta / in-app update client: GitHub Releases check,
//! `AEDLT001` patch apply, and fail-closed verification.
//!
//! This is the client half of the release system whose producer
//! half already exists in the tree: CI publishes a GitHub Release
//! with `aether-update.json` + per-ABI APKs + optional `.aedelta`
//! patches (`tools/make_update_manifest.py`,
//! `tools/make_delta.py`). The Kotlin app shipped the same format;
//! this module is the Rust client for it, so an installed build
//! can update itself without a server of ours — GitHub Releases
//! is only a file host here.
//!
//! # Flow
//!
//! 1. [`UpdateClient::check_latest`] GETs
//!    `https://api.github.com/repos/<owner>/<repo>/releases/latest`
//!    (unauthenticated; 403/429 is [`UpdateError::RateLimited`] —
//!    the caller shows "check later", it never retries in a loop),
//!    downloads the `aether-update.json` asset, and validates it:
//!    application id must match the installed app, `versionCode`
//!    must be strictly greater (no downgrade, no same-version
//!    reinstall), the tag must match the release, an asset must
//!    exist for this ABI, and every download URL must be an
//!    `https://github.com/<owner>/<repo>/releases/download/<tag>/…`
//!    URL. A delta is offered only when it patches *exactly* the
//!    installed APK (`fromSha256` == installed APK SHA-256 **and**
//!    `fromVersionCode` == installed `versionCode`) and is smaller
//!    than the full APK.
//! 2. [`UpdateClient::download_and_verify`] downloads the delta
//!    (or the full APK), applies [`apply_delta`] when patching,
//!    and verifies the result **before** anything is handed to
//!    the installer: exact size, SHA-256 == the manifest hash,
//!    and the APK signing-certificate set (SHA-256 fingerprints
//!    from the APK Signature Scheme v2/v3 signing block, see
//!    [`apk_cert_sha256_fingerprints`]) must equal the installed
//!    app's certificate set. Any mismatch is an error and no
//!    file is left at the destination. A delta that fails for
//!    any reason falls back to the full download; a full
//!    download that fails verification is a hard error.
//! 3. The verified APK is written atomically (`.part` + rename).
//!    Handing it to Android's installer (user-confirmed
//!    `PackageInstaller` / install intent) is the app layer's
//!    job; silent install is not possible for a normal app and
//!    is not attempted here.
//!
//! # Trust model, honestly
//!
//! The manifest is not separately signed. The trust roots are
//! (a) TLS to GitHub for the manifest and the bytes, and (b) the
//! signing-certificate pin: whoever controls the release still
//! cannot produce an installable update without the app's
//! signing key, because the certificate set must equal the
//! installed app's and Android itself enforces the same rule at
//! install time. This module extracts certificates from the
//! signing block; it does not re-verify the APK signature
//! cryptographically — Android's installer does that, and a bad
//! signature fails the install with the old app intact. What
//! this module guarantees is that nothing unverified, downgraded,
//! wrong-app, or wrong-certificate ever reaches that installer.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Name of the update manifest asset in every GitHub Release.
pub const UPDATE_MANIFEST_NAME: &str = "aether-update.json";
/// GitHub REST API base URL.
pub const GITHUB_API_BASE: &str = "https://api.github.com";
/// Magic at the start of every (gunzipped) delta patch.
pub const DELTA_MAGIC: &[u8; 8] = b"AEDLT001";
/// Hard cap on an APK (or reconstructed APK) this client will
/// download or build. The real APK is tens of MiB; anything near
/// this cap is not our release.
pub const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;
/// Hard cap on the update manifest download.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Errors from the update client. Every variant is fail-closed:
/// on any of these, nothing is installed and no verified file is
/// produced.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// The HTTPS request failed.
    #[error("update HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// GitHub rate-limited the unauthenticated check (403/429).
    /// The caller must stop and show "check later" — never loop.
    #[error("GitHub rate-limited the update check; try again later")]
    RateLimited,
    /// The server rejected the request (non-2xx).
    #[error("update server rejected the request (HTTP {status}): {body}")]
    Rejected {
        /// HTTP status code.
        status: u16,
        /// Response body, truncated for logging.
        body: String,
    },
    /// The release / manifest is malformed or does not describe
    /// an update this client may take.
    #[error("invalid update metadata: {0}")]
    Invalid(String),
    /// Downloaded or reconstructed bytes failed verification
    /// (size, SHA-256, delta apply, or signing certificate).
    #[error("update verification failed: {0}")]
    Verification(String),
    /// Writing the verified APK failed.
    #[error("update storage failed: {0}")]
    Storage(#[from] std::io::Error),
}

fn invalid(message: impl Into<String>) -> UpdateError {
    UpdateError::Invalid(message.into())
}

fn verification(message: impl Into<String>) -> UpdateError {
    UpdateError::Verification(message.into())
}

/// The installed app, as the app layer reports it
/// (`PackageManager`: application id, `versionCode`, the APK at
/// `sourceDir` hashed with [`sha256_hex`], and the device ABI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    /// Android application id, e.g. `com.aethermesh.p2p.qzkxvm`.
    pub application_id: String,
    /// Installed `versionCode` (monotonic; ordering is by this,
    /// never by version-name string comparison).
    pub version_code: i64,
    /// Device ABI, e.g. `arm64-v8a`.
    pub abi: String,
    /// Lowercase hex SHA-256 of the installed APK file.
    pub apk_sha256_hex: String,
}

/// One ABI's APK in the update manifest.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAsset {
    /// ABI this APK is for, e.g. `arm64-v8a`.
    pub abi: String,
    /// Asset file name in the release.
    pub file: String,
    /// Exact APK size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the APK.
    pub sha256: String,
    /// Tag-pinned GitHub release download URL.
    pub url: String,
    /// Delta patch from the previous release, if CI produced one
    /// that was smaller than the full APK.
    #[serde(default)]
    pub delta: Option<DeltaAsset>,
}

/// A delta patch asset in the update manifest.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeltaAsset {
    /// Asset file name in the release (`*.aedelta`).
    pub file: String,
    /// Exact patch size in bytes.
    pub size: u64,
    /// Tag-pinned GitHub release download URL.
    pub url: String,
    /// `versionCode` of the APK this patch applies to.
    pub from_version_code: i64,
    /// Hex SHA-256 of the APK this patch applies to.
    pub from_sha256: String,
}

/// The `aether-update.json` manifest published with each release
/// (produced by `tools/make_update_manifest.py`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    /// Android application id the release is for.
    pub application_id: String,
    /// Release `versionCode`.
    pub version_code: i64,
    /// Release version name, for display.
    pub version_name: String,
    /// Release tag, e.g. `v2.0.0`.
    pub tag: String,
    /// Release notes in English, for display.
    #[serde(default)]
    pub changelog: String,
    /// Release notes in Bengali, for display. Empty in manifests
    /// published before bilingual notes; the client then falls
    /// back to `changelog`.
    #[serde(default)]
    pub changelog_bn: String,
    /// Per-ABI APK assets.
    pub assets: Vec<UpdateAsset>,
}

/// A validated update the client may download: the manifest, the
/// asset for this device's ABI, and whether the delta path
/// applies to the installed APK exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOffer {
    /// The validated manifest.
    pub manifest: UpdateManifest,
    /// The asset for this device's ABI.
    pub asset: UpdateAsset,
    /// True when the asset's delta patches exactly the installed
    /// APK and is smaller than the full download.
    pub use_delta: bool,
}

impl UpdateManifest {
    /// Release notes for the UI language: Bengali when `bn` and
    /// the manifest carries Bengali notes, English otherwise
    /// (including pre-bilingual manifests).
    #[must_use]
    pub fn changelog_for(&self, bn: bool) -> &str {
        if bn && !self.changelog_bn.trim().is_empty() {
            &self.changelog_bn
        } else {
            &self.changelog
        }
    }
}

impl UpdateOffer {
    /// Bytes the download will transfer on the chosen path (for
    /// honest UI: "5 MB instead of 47 MB").
    #[must_use]
    pub fn download_bytes(&self) -> u64 {
        match (&self.asset.delta, self.use_delta) {
            (Some(delta), true) => delta.size,
            _ => self.asset.size,
        }
    }
}

/// The subset of the GitHub "latest release" response we read.
#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

/// GitHub-Releases update client. Production construction is
/// [`UpdateClient::new`] (HTTPS-only, `api.github.com`); the
/// loopback-HTTP test mode exists only inside this crate's tests.
#[derive(Clone, Debug)]
pub struct UpdateClient {
    http: reqwest::Client,
    api_base: String,
    allow_loopback_http: bool,
}

impl Default for UpdateClient {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateClient {
    /// Production client: `https://api.github.com`, HTTPS-only
    /// downloads. No total request timeout: a tens-of-MB APK on
    /// slow mobile data legitimately takes minutes, and a total
    /// cap killed it mid-body with no resume. Connect and
    /// per-read idle timeouts still bound a dead peer; the size
    /// caps bound the download itself.
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(20))
            .read_timeout(std::time::Duration::from_secs(60))
            .user_agent("aether-update-client")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            api_base: GITHUB_API_BASE.to_string(),
            allow_loopback_http: false,
        }
    }

    /// Check the latest GitHub Release of `owner/repo` for an
    /// update to `installed`. Returns `Ok(None)` when there is
    /// no release, the latest release is a draft / (unallowed)
    /// prerelease, or it is not newer than the installed build.
    /// A malformed or mismatched manifest is an error, never a
    /// silent "up to date" — the user must see that the check
    /// itself failed.
    ///
    /// # Errors
    ///
    /// [`UpdateError::RateLimited`] on 403/429 (stop, do not
    /// retry in a loop), [`UpdateError::Invalid`] on a manifest
    /// that fails validation, and HTTP errors as-is.
    pub async fn check_latest(
        &self,
        owner: &str,
        repo: &str,
        installed: &InstalledApp,
        allow_prerelease: bool,
    ) -> Result<Option<UpdateOffer>, UpdateError> {
        validate_repo_part(owner)?;
        validate_repo_part(repo)?;
        let url = format!("{}/repos/{owner}/{repo}/releases/latest", self.api_base);
        let release: GithubRelease = match self.get_json(&url).await? {
            Some(release) => release,
            None => return Ok(None),
        };
        if release.draft || (release.prerelease && !allow_prerelease) {
            return Ok(None);
        }
        let manifest_asset = release
            .assets
            .iter()
            .find(|asset| asset.name == UPDATE_MANIFEST_NAME)
            .ok_or_else(|| {
                invalid(format!(
                    "release {} has no {UPDATE_MANIFEST_NAME} asset",
                    release.tag_name
                ))
            })?;
        self.validate_download_url(&manifest_asset.browser_download_url, owner, repo, None)?;
        let manifest_bytes = self
            .download_capped(
                &manifest_asset.browser_download_url,
                None,
                MAX_MANIFEST_BYTES,
            )
            .await?;
        let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| invalid(format!("{UPDATE_MANIFEST_NAME} is not valid: {e}")))?;
        self.validate_manifest(&manifest, &release.tag_name, owner, repo, installed)?;
        if manifest.version_code <= installed.version_code {
            return Ok(None);
        }
        let asset = manifest
            .assets
            .iter()
            .find(|asset| asset.abi == installed.abi)
            .ok_or_else(|| invalid(format!("no update asset for ABI {}", installed.abi)))?
            .clone();
        let use_delta = asset.delta.as_ref().is_some_and(|delta| {
            delta.from_version_code == installed.version_code
                && delta
                    .from_sha256
                    .eq_ignore_ascii_case(&installed.apk_sha256_hex)
                && delta.size < asset.size
        });
        Ok(Some(UpdateOffer {
            manifest,
            asset,
            use_delta,
        }))
    }

    /// Download `offer` (delta when it applies, full APK
    /// otherwise or on any delta failure), verify size, SHA-256
    /// and the signing-certificate set, and write the verified APK to
    /// `destination` atomically. `installed_apk` is the installed
    /// APK's bytes (the delta base); `expected_cert_sha256` is
    /// the installed app's signing-certificate fingerprint set
    /// (from [`apk_cert_sha256_fingerprints`] on the installed
    /// APK, or `PackageManager` in the app layer) and must be
    /// non-empty — an empty pin would verify nothing, so it is
    /// refused before any download.
    ///
    /// # Errors
    ///
    /// Any download, apply, or verification failure. On error
    /// the destination is not created (a pre-existing file at
    /// `destination` is left untouched until the rename).
    pub async fn download_and_verify(
        &self,
        offer: &UpdateOffer,
        installed_apk: &[u8],
        expected_cert_sha256: &[String],
        destination: &Path,
    ) -> Result<PathBuf, UpdateError> {
        let expected_certs = normalize_cert_set(expected_cert_sha256)?;
        let apk = if offer.use_delta {
            match self
                .download_via_delta(offer, installed_apk, &expected_certs)
                .await
            {
                Ok(apk) => apk,
                // A bad patch must never become a corrupt install
                // or a dead end: fall back to the full APK, which
                // is verified by exactly the same gate.
                Err(_) => self.download_full(offer, &expected_certs).await?,
            }
        } else {
            self.download_full(offer, &expected_certs).await?
        };
        write_atomically(destination, &apk)?;
        Ok(destination.to_path_buf())
    }

    async fn download_via_delta(
        &self,
        offer: &UpdateOffer,
        installed_apk: &[u8],
        expected_certs: &[String],
    ) -> Result<Vec<u8>, UpdateError> {
        let delta = offer
            .asset
            .delta
            .as_ref()
            .ok_or_else(|| invalid("offer has no delta asset"))?;
        if !sha256_hex(installed_apk).eq_ignore_ascii_case(&delta.from_sha256) {
            return Err(verification(
                "installed APK hash does not match the delta base",
            ));
        }
        let patch = self
            .download_capped(&delta.url, Some(delta.size), MAX_APK_BYTES)
            .await?;
        let apk = apply_delta(installed_apk, &patch)?;
        verify_apk(&apk, &offer.asset, expected_certs)?;
        Ok(apk)
    }

    async fn download_full(
        &self,
        offer: &UpdateOffer,
        expected_certs: &[String],
    ) -> Result<Vec<u8>, UpdateError> {
        let apk = self
            .download_capped(&offer.asset.url, Some(offer.asset.size), MAX_APK_BYTES)
            .await?;
        verify_apk(&apk, &offer.asset, expected_certs)?;
        Ok(apk)
    }

    fn validate_manifest(
        &self,
        manifest: &UpdateManifest,
        release_tag: &str,
        owner: &str,
        repo: &str,
        installed: &InstalledApp,
    ) -> Result<(), UpdateError> {
        if manifest.application_id != installed.application_id {
            return Err(invalid(format!(
                "manifest is for {}, not {}",
                manifest.application_id, installed.application_id
            )));
        }
        if manifest.tag != release_tag {
            return Err(invalid(format!(
                "manifest tag {} does not match release tag {release_tag}",
                manifest.tag
            )));
        }
        if manifest.version_code <= 0 {
            return Err(invalid("manifest versionCode is not positive"));
        }
        if manifest.assets.is_empty() {
            return Err(invalid("manifest has no assets"));
        }
        for asset in &manifest.assets {
            validate_asset_file_name(&asset.file)?;
            if asset.size == 0 || asset.size > MAX_APK_BYTES {
                return Err(invalid(format!(
                    "asset {} size {} is out of bounds",
                    asset.file, asset.size
                )));
            }
            validate_sha256_hex(&asset.sha256, &asset.file)?;
            self.validate_download_url(&asset.url, owner, repo, Some(&manifest.tag))?;
            if let Some(delta) = &asset.delta {
                validate_asset_file_name(&delta.file)?;
                if delta.size == 0 || delta.size > MAX_APK_BYTES {
                    return Err(invalid(format!(
                        "delta {} size {} is out of bounds",
                        delta.file, delta.size
                    )));
                }
                validate_sha256_hex(&delta.from_sha256, &delta.file)?;
                self.validate_download_url(&delta.url, owner, repo, Some(&manifest.tag))?;
            }
        }
        Ok(())
    }

    /// A download URL must be HTTPS (loopback HTTP only in test
    /// mode) and, in production, a tag-pinned release download
    /// URL of exactly this repository — a manifest pointing at
    /// some other host or repo is rejected even though the
    /// certificate pin would also catch the result.
    fn validate_download_url(
        &self,
        url: &str,
        owner: &str,
        repo: &str,
        tag: Option<&str>,
    ) -> Result<(), UpdateError> {
        let parsed =
            url::Url::parse(url).map_err(|e| invalid(format!("download URL is not a URL: {e}")))?;
        if self.allow_loopback_http && parsed.scheme() == "http" && is_loopback(&parsed) {
            return Ok(());
        }
        if parsed.scheme() != "https" {
            return Err(invalid(format!(
                "download URL must be https, got scheme {}",
                parsed.scheme()
            )));
        }
        if parsed.host_str() != Some("github.com") {
            return Err(invalid("download URL host is not github.com"));
        }
        if let Some(tag) = tag {
            let prefix = format!("/{owner}/{repo}/releases/download/{tag}/");
            if !parsed.path().starts_with(&prefix) {
                return Err(invalid(
                    "download URL is not a tag-pinned release URL of this repository",
                ));
            }
        }
        Ok(())
    }

    /// GET JSON; `Ok(None)` on 404 (no releases yet).
    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<Option<T>, UpdateError> {
        let response = self
            .http
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await?;
        let status = response.status();
        if status.as_u16() == 403 || status.as_u16() == 429 {
            return Err(UpdateError::RateLimited);
        }
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            let body: String = response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            return Err(UpdateError::Rejected {
                status: status.as_u16(),
                body,
            });
        }
        let bytes = read_capped(response, MAX_MANIFEST_BYTES).await?;
        let value = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(format!("GitHub release response is not valid: {e}")))?;
        Ok(Some(value))
    }

    /// Download exactly `expected_size` bytes when given, never
    /// more than `max_bytes`. A size mismatch is a verification
    /// failure, not a truncation to paper over.
    async fn download_capped(
        &self,
        url: &str,
        expected_size: Option<u64>,
        max_bytes: u64,
    ) -> Result<Vec<u8>, UpdateError> {
        let response = self.http.get(url).send().await?;
        let status = response.status();
        if status.as_u16() == 403 || status.as_u16() == 429 {
            return Err(UpdateError::RateLimited);
        }
        if !status.is_success() {
            let body: String = response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            return Err(UpdateError::Rejected {
                status: status.as_u16(),
                body,
            });
        }
        if let Some(length) = response.content_length()
            && (length > max_bytes || expected_size.is_some_and(|size| size != length))
        {
            return Err(verification(format!(
                "download size {length} does not match the manifest"
            )));
        }
        let bytes = read_capped(response, max_bytes).await?;
        if expected_size.is_some_and(|size| size != bytes.len() as u64) {
            return Err(verification(
                "downloaded byte count does not match the manifest",
            ));
        }
        Ok(bytes)
    }
}

async fn read_capped(
    mut response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, UpdateError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err(verification("download exceeds the size cap"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn is_loopback(parsed: &url::Url) -> bool {
    matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
}

fn validate_repo_part(part: &str) -> Result<(), UpdateError> {
    if part.is_empty()
        || part.len() > 100
        || part.contains("..")
        || !part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid(format!("invalid GitHub owner/repo: {part}")));
    }
    Ok(())
}

fn validate_asset_file_name(file: &str) -> Result<(), UpdateError> {
    if file.is_empty()
        || file.len() > 200
        || file.contains('/')
        || file.contains('\\')
        || file.contains("..")
    {
        return Err(invalid(format!("invalid asset file name: {file}")));
    }
    Ok(())
}

fn validate_sha256_hex(value: &str, context: &str) -> Result<(), UpdateError> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid(format!(
            "SHA-256 for {context} is not 64 hex characters"
        )));
    }
    Ok(())
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The verification gate every downloaded or reconstructed APK
/// must pass: exact size, SHA-256 == manifest, and the signing
/// certificate set == `expected_cert_sha256` (normalized:
/// colons/spaces stripped, lowercased). An empty expected set
/// verifies nothing and is refused.
///
/// # Errors
///
/// [`UpdateError::Verification`] on any mismatch, including an
/// APK with no v2/v3 signing block (v1-only or unsigned APKs
/// are never accepted as updates).
pub fn verify_apk(
    apk: &[u8],
    asset: &UpdateAsset,
    expected_cert_sha256: &[String],
) -> Result<(), UpdateError> {
    let expected_certs = normalize_cert_set(expected_cert_sha256)?;
    if apk.len() as u64 != asset.size {
        return Err(verification(format!(
            "APK size {} does not match manifest size {}",
            apk.len(),
            asset.size
        )));
    }
    let actual_sha256 = sha256_hex(apk);
    if !actual_sha256.eq_ignore_ascii_case(&asset.sha256) {
        return Err(verification("APK SHA-256 does not match the manifest"));
    }
    let actual_certs = apk_cert_sha256_fingerprints(apk)?;
    if actual_certs != expected_certs {
        return Err(verification(
            "APK signing certificate does not match the installed app",
        ));
    }
    Ok(())
}

fn normalize_cert_set(certs: &[String]) -> Result<Vec<String>, UpdateError> {
    if certs.is_empty() {
        return Err(verification(
            "no expected signing certificate supplied; refusing to verify against nothing",
        ));
    }
    let mut normalized: Vec<String> = Vec::with_capacity(certs.len());
    for cert in certs {
        let cleaned: String = cert
            .chars()
            .filter(|c| *c != ':' && !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        validate_sha256_hex(&cleaned, "expected signing certificate").map_err(|_| {
            verification("expected signing certificate is not a SHA-256 fingerprint")
        })?;
        if !normalized.contains(&cleaned) {
            normalized.push(cleaned);
        }
    }
    normalized.sort();
    Ok(normalized)
}

/// Apply an `AEDLT001` delta patch (gzip-compressed, as produced
/// by `tools/make_delta.py`) to the installed APK bytes.
///
/// Format after gunzip, big-endian: magic `AEDLT001`, `i64`
/// new size, 32-byte SHA-256 of the new file, then ops —
/// `0x00` END, `0x01` COPY (`i64` old offset, `i32` length),
/// `0x02` DATA (`i32` length, raw bytes). Every bound is
/// checked: copy ranges must lie inside the old file, the
/// output must be exactly the declared size, END must be the
/// last byte, and the output SHA-256 must equal the header
/// hash. The caller still runs [`verify_apk`] against the
/// manifest afterwards — the patch header is never trusted on
/// its own.
///
/// # Errors
///
/// [`UpdateError::Verification`] on any malformed, out-of-bounds,
/// oversized, or hash-mismatching patch.
pub fn apply_delta(old: &[u8], patch_gzip: &[u8]) -> Result<Vec<u8>, UpdateError> {
    if patch_gzip.len() as u64 > MAX_APK_BYTES {
        return Err(verification("delta patch exceeds the size cap"));
    }
    // Decompressed cap: the reconstructed APK plus op overhead.
    // A patch that expands past this is not one of ours.
    let cap = MAX_APK_BYTES + 16 * 1024 * 1024;
    let decoder = flate2::read::GzDecoder::new(patch_gzip);
    let mut raw = Vec::new();
    decoder
        .take(cap + 1)
        .read_to_end(&mut raw)
        .map_err(|e| verification(format!("delta patch is not valid gzip: {e}")))?;
    if raw.len() as u64 > cap {
        return Err(verification("delta patch expands past the size cap"));
    }
    // The gzip decoder ignores trailing bytes after the member;
    // the producer emits exactly one member, so verify the
    // trailer (CRC-32 + uncompressed size) against the decoded
    // bytes — appended junk then fails closed instead of being
    // silently ignored.
    if patch_gzip.len() < 18 {
        return Err(verification("delta patch is too small to be gzip"));
    }
    let trailer = &patch_gzip[patch_gzip.len() - 8..];
    let expected_crc = u32::from_le_bytes(trailer[..4].try_into().unwrap_or([0; 4]));
    let expected_size = u32::from_le_bytes(trailer[4..].try_into().unwrap_or([0; 4]));
    if u32::try_from(raw.len()).ok() != Some(expected_size) || expected_crc != crc32(&raw) {
        return Err(verification(
            "delta patch gzip trailer does not match its contents",
        ));
    }
    apply_delta_raw(old, &raw)
}

/// CRC-32 (IEEE, as in the gzip trailer).
#[expect(clippy::cast_possible_truncation)] // table index i < 256, in const context
fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32; // i < 256
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc = TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

fn apply_delta_raw(old: &[u8], raw: &[u8]) -> Result<Vec<u8>, UpdateError> {
    let header_len = DELTA_MAGIC.len() + 8 + 32;
    if raw.len() < header_len || &raw[..DELTA_MAGIC.len()] != DELTA_MAGIC {
        return Err(verification("delta patch has no AEDLT001 header"));
    }
    let new_size = i64::from_be_bytes(
        raw[8..16]
            .try_into()
            .map_err(|_| verification("delta header is truncated"))?,
    );
    let new_size = usize::try_from(new_size)
        .ok()
        .filter(|size| *size > 0 && *size as u64 <= MAX_APK_BYTES)
        .ok_or_else(|| verification("delta declares an out-of-bounds new size"))?;
    let expected_sha256 = &raw[16..48];
    let mut cursor = header_len;
    let mut output: Vec<u8> = Vec::with_capacity(new_size);
    loop {
        let op = *raw
            .get(cursor)
            .ok_or_else(|| verification("delta patch ends without END"))?;
        cursor += 1;
        match op {
            0x00 => {
                if cursor != raw.len() {
                    return Err(verification("delta patch has trailing bytes after END"));
                }
                break;
            }
            0x01 => {
                let offset = read_be_i64(raw, &mut cursor)?;
                let length = read_be_i32(raw, &mut cursor)?;
                if offset < 0 || length <= 0 {
                    return Err(verification("delta COPY has a negative offset or length"));
                }
                let (offset, length) = (
                    usize::try_from(offset)
                        .map_err(|_| verification("delta COPY offset out of range"))?,
                    usize::try_from(length)
                        .map_err(|_| verification("delta COPY length out of range"))?,
                );
                let end = offset
                    .checked_add(length)
                    .filter(|end| *end <= old.len())
                    .ok_or_else(|| verification("delta COPY range is outside the old APK"))?;
                if output
                    .len()
                    .checked_add(length)
                    .is_none_or(|n| n > new_size)
                {
                    return Err(verification("delta output exceeds the declared new size"));
                }
                output.extend_from_slice(&old[offset..end]);
            }
            0x02 => {
                let length = read_be_i32(raw, &mut cursor)?;
                if length <= 0 {
                    return Err(verification("delta DATA has a non-positive length"));
                }
                let length = usize::try_from(length)
                    .map_err(|_| verification("delta DATA length out of range"))?;
                let end = cursor
                    .checked_add(length)
                    .filter(|end| *end <= raw.len())
                    .ok_or_else(|| verification("delta DATA overruns the patch"))?;
                if output
                    .len()
                    .checked_add(length)
                    .is_none_or(|n| n > new_size)
                {
                    return Err(verification("delta output exceeds the declared new size"));
                }
                output.extend_from_slice(&raw[cursor..end]);
                cursor = end;
            }
            other => {
                return Err(verification(format!(
                    "delta patch has unknown op 0x{other:02x}"
                )));
            }
        }
    }
    if output.len() != new_size {
        return Err(verification(
            "delta output size does not match the declared new size",
        ));
    }
    if Sha256::digest(&output).as_slice() != expected_sha256 {
        return Err(verification(
            "delta output SHA-256 does not match the patch header",
        ));
    }
    Ok(output)
}

fn read_be_i64(raw: &[u8], cursor: &mut usize) -> Result<i64, UpdateError> {
    let end = cursor
        .checked_add(8)
        .filter(|end| *end <= raw.len())
        .ok_or_else(|| verification("delta patch is truncated"))?;
    let value = i64::from_be_bytes(
        raw[*cursor..end]
            .try_into()
            .map_err(|_| verification("delta patch is truncated"))?,
    );
    *cursor = end;
    Ok(value)
}

fn read_be_i32(raw: &[u8], cursor: &mut usize) -> Result<i32, UpdateError> {
    let end = cursor
        .checked_add(4)
        .filter(|end| *end <= raw.len())
        .ok_or_else(|| verification("delta patch is truncated"))?;
    let value = i32::from_be_bytes(
        raw[*cursor..end]
            .try_into()
            .map_err(|_| verification("delta patch is truncated"))?,
    );
    *cursor = end;
    Ok(value)
}

/// SHA-256 fingerprints (lowercase hex, sorted, deduplicated) of
/// the signer certificates in an APK's Signature Scheme v2/v3
/// signing block.
///
/// Parses the ZIP end-of-central-directory, locates the APK
/// signing block immediately before the central directory, and
/// walks the v2 (`0x7109871a`), v3 (`0xf05368c0`), and v3.1
/// (`0x1b93ad61`) signer sequences to their X.509 certificates.
/// This identifies *whose* key signed the APK; Android's
/// installer remains the authority that verifies the signature
/// itself.
///
/// # Errors
///
/// [`UpdateError::Verification`] when there is no signing block,
/// no v2/v3 signer, or any length field is out of bounds —
/// v1-only and unsigned APKs fail closed.
pub fn apk_cert_sha256_fingerprints(apk: &[u8]) -> Result<Vec<String>, UpdateError> {
    let block = signing_block(apk)?;
    let mut fingerprints: Vec<String> = Vec::new();
    // ID-value pairs between the leading size and the footer.
    let mut cursor = 8usize;
    let pairs_end = block
        .len()
        .checked_sub(24)
        .ok_or_else(|| verification("APK signing block is truncated"))?;
    while cursor < pairs_end {
        let pair_len = usize::try_from(read_le_u64(block, cursor)?)
            .map_err(|_| verification("APK signing block pair is out of bounds"))?;
        cursor += 8;
        let entry_boundary = cursor
            .checked_add(pair_len)
            .filter(|end| *end <= pairs_end)
            .ok_or_else(|| verification("APK signing block pair is out of bounds"))?;
        if pair_len < 4 {
            return Err(verification("APK signing block pair is out of bounds"));
        }
        let id = read_le_u32(block, cursor)?;
        let value = &block[cursor + 4..entry_boundary];
        if matches!(id, 0x7109_871a | 0xf053_68c0 | 0x1b93_ad61) {
            collect_signer_certs(value, &mut fingerprints)?;
        }
        cursor = entry_boundary;
    }
    if fingerprints.is_empty() {
        return Err(verification(
            "APK has no v2/v3 signer certificate (unsigned or v1-only)",
        ));
    }
    fingerprints.sort();
    fingerprints.dedup();
    Ok(fingerprints)
}

/// The APK signing block bytes, located via the ZIP
/// end-of-central-directory record.
fn signing_block(apk: &[u8]) -> Result<&[u8], UpdateError> {
    const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
    const BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
    if apk.len() < 22 {
        return Err(verification("APK is too small to be a ZIP archive"));
    }
    // EOCD is at most 22 + 65535 (comment) bytes from the end.
    let search_start = apk.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    let mut pos = apk.len() - 22;
    loop {
        if &apk[pos..pos + 4] == EOCD_SIGNATURE {
            let comment_len = u16::from_le_bytes([apk[pos + 20], apk[pos + 21]]) as usize;
            if pos + 22 + comment_len == apk.len() {
                eocd = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd.ok_or_else(|| verification("APK has no ZIP end-of-central-directory"))?;
    let cd_offset = usize::try_from(read_le_u32(apk, eocd + 16)?)
        .map_err(|_| verification("APK central directory offset is invalid"))?;
    if cd_offset == 0xffff_ffff || cd_offset > apk.len() || cd_offset < 24 {
        return Err(verification("APK central directory offset is invalid"));
    }
    let footer = &apk[cd_offset - 24..cd_offset];
    if &footer[8..24] != BLOCK_MAGIC {
        return Err(verification("APK has no signing block"));
    }
    let block_size = usize::try_from(u64::from_le_bytes(
        footer[..8]
            .try_into()
            .map_err(|_| verification("APK signing block footer is truncated"))?,
    ))
    .map_err(|_| verification("APK signing block size is out of bounds"))?;
    // Total block size = block_size + 8 (the leading size field).
    let block_start = block_size
        .checked_add(8)
        .and_then(|total| cd_offset.checked_sub(total))
        .ok_or_else(|| verification("APK signing block size is out of bounds"))?;
    let block = &apk[block_start..cd_offset];
    if usize::try_from(read_le_u64(block, 0)?).ok() != Some(block_size) {
        return Err(verification("APK signing block size fields disagree"));
    }
    Ok(block)
}

/// Walk one v2/v3 signer sequence and collect certificate
/// fingerprints. Signer layout (length-prefixed, little-endian):
/// signer { `signed_data`, signatures, `public_key` }, where
/// `signed_data` { digests, certificates, … } and each sequence is
/// a run of length-prefixed items. Only the first two sequences
/// of `signed_data` are read, so v3's extra SDK fields are fine.
fn collect_signer_certs(value: &[u8], fingerprints: &mut Vec<String>) -> Result<(), UpdateError> {
    for signer in length_prefixed_items(value)? {
        let mut fields = length_prefixed_items(signer)?.into_iter();
        let signed_data = fields
            .next()
            .ok_or_else(|| verification("APK signer has no signed data"))?;
        let mut sequences = length_prefixed_items(signed_data)?.into_iter();
        let _digests = sequences
            .next()
            .ok_or_else(|| verification("APK signer has no digests"))?;
        let certificates = sequences
            .next()
            .ok_or_else(|| verification("APK signer has no certificates"))?;
        let certs = length_prefixed_items(certificates)?;
        if certs.is_empty() {
            return Err(verification("APK signer certificate list is empty"));
        }
        for cert in certs {
            if cert.is_empty() || fingerprints.len() >= 32 {
                return Err(verification("APK signer certificate list is implausible"));
            }
            fingerprints.push(sha256_hex(cert));
        }
    }
    Ok(())
}

/// Split a run of `u32`-length-prefixed items; any overrun or
/// trailing byte is an error.
fn length_prefixed_items(bytes: &[u8]) -> Result<Vec<&[u8]>, UpdateError> {
    let mut items = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let length = read_le_u32(bytes, cursor)? as usize;
        cursor += 4;
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| verification("APK signing block item is out of bounds"))?;
        items.push(&bytes[cursor..end]);
        cursor = end;
    }
    Ok(items)
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, UpdateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| verification("APK is truncated"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| verification("APK is truncated"))?;
    Ok(u32::from_le_bytes(
        slice
            .try_into()
            .map_err(|_| verification("APK is truncated"))?,
    ))
}

fn read_le_u64(bytes: &[u8], offset: usize) -> Result<u64, UpdateError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| verification("APK is truncated"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| verification("APK is truncated"))?;
    Ok(u64::from_le_bytes(
        slice
            .try_into()
            .map_err(|_| verification("APK is truncated"))?,
    ))
}

/// Write `bytes` to `destination` via a `.part` sibling + rename,
/// so a crash mid-write never leaves a truncated APK at the
/// destination. The `.part` file is removed on failure.
fn write_atomically(destination: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let part = destination.with_extension("apk.part");
    let write = (|| -> Result<(), UpdateError> {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&part)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&part, destination)?;
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    write
}

#[cfg(test)]
impl UpdateClient {
    /// Test client against a loopback fake GitHub.
    fn for_test(api_base: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            api_base,
            allow_loopback_http: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write as _;
    use std::sync::{Arc, Mutex};

    /// A synthetic APK: dummy local entries, a v2 signing block
    /// carrying `cert` as the signer certificate, a dummy central
    /// directory, and an EOCD. Enough structure for the cert
    /// parser; not a real installable APK.
    fn synthetic_apk(cert: &[u8], payload: &[u8]) -> Vec<u8> {
        fn lp(items: &[&[u8]]) -> Vec<u8> {
            let mut out = Vec::new();
            for item in items {
                out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_le_bytes());
                out.extend_from_slice(item);
            }
            out
        }
        let digests = lp(&[b"digest"]);
        let certificates = lp(&[cert]);
        let signed_data = lp(&[&digests, &certificates, b"attrs"]);
        let signer = lp(&[&signed_data, b"signatures", b"public-key"]);
        let signers = lp(&[&signer]);
        let mut pair = Vec::new();
        pair.extend_from_slice(&u64::try_from(signers.len() + 4).unwrap().to_le_bytes());
        pair.extend_from_slice(&0x7109_871a_u32.to_le_bytes());
        pair.extend_from_slice(&signers);
        // Signing block: size, pairs, size, magic. Size counts
        // everything after the leading size field.
        let block_size = pair.len() + 8 + 16;
        let mut apk = Vec::new();
        apk.extend_from_slice(payload);
        apk.extend_from_slice(&u64::try_from(block_size).unwrap().to_le_bytes());
        apk.extend_from_slice(&pair);
        apk.extend_from_slice(&u64::try_from(block_size).unwrap().to_le_bytes());
        apk.extend_from_slice(b"APK Sig Block 42");
        let cd_offset = apk.len();
        apk.extend_from_slice(b"PK\x01\x02central-directory-dummy");
        let cd_size = apk.len() - cd_offset;
        apk.extend_from_slice(b"PK\x05\x06");
        apk.extend_from_slice(&[0u8; 8]); // disk numbers + entry counts
        apk.extend_from_slice(&u32::try_from(cd_size).unwrap().to_le_bytes());
        apk.extend_from_slice(&u32::try_from(cd_offset).unwrap().to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes()); // comment length
        apk
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Build an `AEDLT001` patch: COPY the first `copy_len` bytes, then DATA
    /// the rest of `new`.
    fn make_patch(old: &[u8], new: &[u8], copy_len: usize) -> Vec<u8> {
        assert_eq!(&old[..copy_len], &new[..copy_len]);
        let mut raw = Vec::new();
        raw.extend_from_slice(DELTA_MAGIC);
        raw.extend_from_slice(&i64::try_from(new.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(Sha256::digest(new).as_slice());
        raw.push(0x01);
        raw.extend_from_slice(&0i64.to_be_bytes());
        raw.extend_from_slice(&i32::try_from(copy_len).unwrap().to_be_bytes());
        raw.push(0x02);
        raw.extend_from_slice(&i32::try_from(new.len() - copy_len).unwrap().to_be_bytes());
        raw.extend_from_slice(&new[copy_len..]);
        raw.push(0x00);
        gzip(&raw)
    }

    #[test]
    fn delta_apply_round_trip_and_rejects_garbage() {
        let old = synthetic_apk(b"CERT-A", b"old-payload-0123456789");
        let new = synthetic_apk(b"CERT-A", b"old-payload-0123456789-new");
        let patch = make_patch(&old, &new, 16);
        assert_eq!(apply_delta(&old, &patch).unwrap(), new);

        // Not gzip, wrong magic, truncated, copy out of bounds,
        // and a header hash that does not match the output all
        // fail closed.
        assert!(apply_delta(&old, b"not gzip").is_err());
        assert!(apply_delta(&old, &gzip(b"NOPE")).is_err());
        assert!(apply_delta(&old[..8], &patch).is_err());
        let mut bad_hash_raw = Vec::new();
        bad_hash_raw.extend_from_slice(DELTA_MAGIC);
        bad_hash_raw.extend_from_slice(&i64::try_from(new.len()).unwrap().to_be_bytes());
        bad_hash_raw.extend_from_slice(&[0u8; 32]);
        bad_hash_raw.push(0x02);
        bad_hash_raw.extend_from_slice(&i32::try_from(new.len()).unwrap().to_be_bytes());
        bad_hash_raw.extend_from_slice(&new);
        bad_hash_raw.push(0x00);
        assert!(apply_delta(&old, &gzip(&bad_hash_raw)).is_err());
        // Trailing bytes after END.
        let mut trailing = make_patch(&old, &new, 16);
        trailing.extend_from_slice(b"junk");
        assert!(apply_delta(&old, &trailing).is_err());
    }

    #[test]
    fn cert_fingerprints_parse_and_verify_fails_closed() {
        let apk = synthetic_apk(b"CERT-A", b"payload");
        let fingerprints = apk_cert_sha256_fingerprints(&apk).unwrap();
        assert_eq!(fingerprints, vec![sha256_hex(b"CERT-A")]);

        let asset = UpdateAsset {
            abi: "arm64-v8a".to_string(),
            file: "aether-arm64-v8a.apk".to_string(),
            size: apk.len() as u64,
            sha256: sha256_hex(&apk),
            url: "https://github.com/o/r/releases/download/v2/a.apk".to_string(),
            delta: None,
        };
        // Colon-separated uppercase pin (apksigner format) matches.
        let pin = fingerprints[0]
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        verify_apk(&apk, &asset, &[pin]).unwrap();
        // Wrong cert, empty pin, wrong hash, unsigned APK: all fail.
        assert!(verify_apk(&apk, &asset, &[sha256_hex(b"CERT-B")]).is_err());
        assert!(verify_apk(&apk, &asset, &[]).is_err());
        let mut wrong_hash = asset.clone();
        wrong_hash.sha256 = sha256_hex(b"other");
        assert!(verify_apk(&apk, &wrong_hash, &fingerprints).is_err());
        assert!(apk_cert_sha256_fingerprints(b"PK\x05\x06unsigned").is_err());
        assert!(apk_cert_sha256_fingerprints(b"").is_err());
    }

    /// Fake GitHub: serves `routes` (path → (status, body)) for
    /// `requests` requests, recording hit paths.
    async fn fake_github(
        make_routes: impl FnOnce(&str) -> HashMap<String, (u16, Vec<u8>)>,
        requests: usize,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = make_routes(&format!("http://{addr}"));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits_server = Arc::clone(&hits);
        tokio::spawn(async move {
            for _ in 0..requests {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let mut read = 0;
                while let Ok(n) = socket.read(&mut buf[read..]).await {
                    if n == 0 {
                        break;
                    }
                    read += n;
                    if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let path = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                hits_server.lock().unwrap().push(path.clone());
                let (status, body) = routes.get(&path).cloned().unwrap_or((404, b"{}".to_vec()));
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[test]
    fn changelog_for_picks_bengali_with_english_fallback() {
        let mut manifest: UpdateManifest = serde_json::from_value(serde_json::json!({
            "applicationId": "com.example.aether",
            "versionCode": 2,
            "versionName": "2.0.0",
            "tag": "v2.0.0",
            "changelog": "English notes",
            "changelogBn": "বাংলা নোট",
            "assets": [],
        }))
        .unwrap();
        assert_eq!(manifest.changelog_for(false), "English notes");
        assert_eq!(manifest.changelog_for(true), "বাংলা নোট");
        // Pre-bilingual manifest: no changelogBn field at all.
        manifest.changelog_bn = String::new();
        assert_eq!(manifest.changelog_for(true), "English notes");
        let legacy: UpdateManifest = serde_json::from_value(serde_json::json!({
            "applicationId": "com.example.aether",
            "versionCode": 2,
            "versionName": "2.0.0",
            "tag": "v2.0.0",
            "changelog": "English notes",
            "assets": [],
        }))
        .unwrap();
        assert_eq!(legacy.changelog_for(true), "English notes");
    }

    fn manifest_json(
        base: &str,
        version_code: i64,
        apk: &[u8],
        delta: Option<(&[u8], i64, &str)>,
    ) -> Vec<u8> {
        let delta_json = match delta {
            Some((patch, from_version, from_sha)) => serde_json::json!({
                "file": "aether-arm64-v8a.aedelta",
                "size": patch.len(),
                "url": format!("{base}/dl/aether-arm64-v8a.aedelta"),
                "fromVersionCode": from_version,
                "fromSha256": from_sha,
            }),
            None => serde_json::Value::Null,
        };
        serde_json::to_vec(&serde_json::json!({
            "applicationId": "com.example.aether",
            "versionCode": version_code,
            "versionName": "2.0.0",
            "tag": "v2.0.0",
            "changelog": "notes",
            "assets": [{
                "abi": "arm64-v8a",
                "file": "aether-arm64-v8a.apk",
                "size": apk.len(),
                "sha256": sha256_hex(apk),
                "url": format!("{base}/dl/aether-arm64-v8a.apk"),
                "delta": delta_json,
            }],
        }))
        .unwrap()
    }

    fn release_json(base: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "tag_name": "v2.0.0",
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": UPDATE_MANIFEST_NAME,
                "browser_download_url": format!("{base}/dl/{UPDATE_MANIFEST_NAME}"),
            }],
        }))
        .unwrap()
    }

    fn installed(old_apk: &[u8]) -> InstalledApp {
        InstalledApp {
            application_id: "com.example.aether".to_string(),
            version_code: 1,
            abi: "arm64-v8a".to_string(),
            apk_sha256_hex: sha256_hex(old_apk),
        }
    }

    #[tokio::test]
    async fn check_latest_offers_delta_only_for_exact_base() {
        let payload = vec![b'x'; 8192];
        let old = synthetic_apk(b"CERT-A", &payload);
        let mut new_payload = payload.clone();
        new_payload.extend_from_slice(b"-new");
        let new = synthetic_apk(b"CERT-A", &new_payload);
        let patch = make_patch(&old, &new, 8192);
        assert!(patch.len() < new.len());
        let old_sha = sha256_hex(&old);
        let (base, _hits) = fake_github(
            |base| {
                HashMap::from([
                    (
                        "/repos/o/r/releases/latest".to_string(),
                        (200, release_json(base)),
                    ),
                    (
                        format!("/dl/{UPDATE_MANIFEST_NAME}"),
                        (
                            200,
                            manifest_json(base, 2, &new, Some((&patch, 1, &old_sha))),
                        ),
                    ),
                ])
            },
            2,
        )
        .await;
        let client = UpdateClient::for_test(base);
        let offer = client
            .check_latest("o", "r", &installed(&old), false)
            .await
            .unwrap()
            .expect("update offered");
        assert!(offer.use_delta);
        assert_eq!(offer.download_bytes(), patch.len() as u64);
        assert_eq!(offer.manifest.version_code, 2);

        // Same release, different installed APK: delta must not
        // be offered; the full APK is.
        let other = synthetic_apk(b"CERT-A", b"someone-elses-build!!");
        let (base, _hits) = fake_github(
            |base| {
                HashMap::from([
                    (
                        "/repos/o/r/releases/latest".to_string(),
                        (200, release_json(base)),
                    ),
                    (
                        format!("/dl/{UPDATE_MANIFEST_NAME}"),
                        (
                            200,
                            manifest_json(base, 2, &new, Some((&patch, 1, &old_sha))),
                        ),
                    ),
                ])
            },
            2,
        )
        .await;
        let client = UpdateClient::for_test(base);
        let offer = client
            .check_latest("o", "r", &installed(&other), false)
            .await
            .unwrap()
            .expect("update offered");
        assert!(!offer.use_delta);
        assert_eq!(offer.download_bytes(), new.len() as u64);
    }

    #[tokio::test]
    async fn check_latest_no_downgrade_and_rate_limit() {
        let old = synthetic_apk(b"CERT-A", b"old");
        // Rate limited: 429 is a hard stop, not "up to date".
        let (base, _hits) = fake_github(
            |_base| {
                HashMap::from([(
                    "/repos/o/r/releases/latest".to_string(),
                    (429, b"{}".to_vec()),
                )])
            },
            1,
        )
        .await;
        let client = UpdateClient::for_test(base);
        assert!(matches!(
            client.check_latest("o", "r", &installed(&old), false).await,
            Err(UpdateError::RateLimited)
        ));
        // No releases: 404 means up to date / nothing published.
        let (base, _hits) = fake_github(|_base| HashMap::new(), 1).await;
        let client = UpdateClient::for_test(base);
        assert_eq!(
            client
                .check_latest("o", "r", &installed(&old), false)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines)]
    async fn download_and_verify_delta_full_fallback_and_cert_pin() {
        let old = synthetic_apk(b"CERT-A", b"old-payload-0123456789");
        let new = synthetic_apk(b"CERT-A", b"old-payload-0123456789-new-and-longer");
        let patch = make_patch(&old, &new, 16);
        let certs = vec![sha256_hex(b"CERT-A")];
        let dir = tempfile::tempdir().unwrap();

        let make_offer = |base: &str| UpdateOffer {
            manifest: UpdateManifest {
                application_id: "com.example.aether".to_string(),
                version_code: 2,
                version_name: "2.0.0".to_string(),
                tag: "v2.0.0".to_string(),
                changelog: String::new(),
                changelog_bn: String::new(),
                assets: vec![],
            },
            asset: UpdateAsset {
                abi: "arm64-v8a".to_string(),
                file: "aether-arm64-v8a.apk".to_string(),
                size: new.len() as u64,
                sha256: sha256_hex(&new),
                url: format!("{base}/dl/aether-arm64-v8a.apk"),
                delta: Some(DeltaAsset {
                    file: "aether-arm64-v8a.aedelta".to_string(),
                    size: patch.len() as u64,
                    url: format!("{base}/dl/aether-arm64-v8a.aedelta"),
                    from_version_code: 1,
                    from_sha256: sha256_hex(&old),
                }),
            },
            use_delta: true,
        };
        let routes = |_base: &str| {
            HashMap::from([
                (
                    "/dl/aether-arm64-v8a.aedelta".to_string(),
                    (200, patch.clone()),
                ),
                ("/dl/aether-arm64-v8a.apk".to_string(), (200, new.clone())),
            ])
        };

        // Delta path: only the patch is fetched.
        let (base, hits) = fake_github(routes, 1).await;
        let client = UpdateClient::for_test(base.clone());
        let dest = dir.path().join("update.apk");
        client
            .download_and_verify(&make_offer(&base), &old, &certs, &dest)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new);
        assert_eq!(hits.lock().unwrap().len(), 1);

        // Wrong installed base: delta is refused locally, the
        // full APK is downloaded and verified instead.
        let (base, hits) = fake_github(routes, 1).await;
        let client = UpdateClient::for_test(base.clone());
        let dest2 = dir.path().join("update2.apk");
        client
            .download_and_verify(&make_offer(&base), b"not the installed apk", &certs, &dest2)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest2).unwrap(), new);
        assert_eq!(
            hits.lock().unwrap().as_slice(),
            ["/dl/aether-arm64-v8a.apk".to_string()]
        );

        // Corrupt delta bytes: apply fails, full download wins.
        let corrupt = vec![0u8; patch.len()];
        let (base, _hits) = fake_github(
            |_base| {
                HashMap::from([
                    ("/dl/aether-arm64-v8a.aedelta".to_string(), (200, corrupt)),
                    ("/dl/aether-arm64-v8a.apk".to_string(), (200, new.clone())),
                ])
            },
            2,
        )
        .await;
        let client = UpdateClient::for_test(base.clone());
        let dest3 = dir.path().join("update3.apk");
        client
            .download_and_verify(&make_offer(&base), &old, &certs, &dest3)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest3).unwrap(), new);

        // Wrong certificate pin: hard failure, no file left.
        // Empty pin: refused before any download.
        let (base, hits) = fake_github(routes, 1).await;
        let client = UpdateClient::for_test(base.clone());
        let mut full_offer = make_offer(&base);
        full_offer.use_delta = false;
        let dest4 = dir.path().join("update4.apk");
        assert!(
            client
                .download_and_verify(&full_offer, &old, &[sha256_hex(b"CERT-B")], &dest4)
                .await
                .is_err()
        );
        assert!(!dest4.exists());
        assert!(
            client
                .download_and_verify(&full_offer, &old, &[], &dest4)
                .await
                .is_err()
        );
        assert!(!dest4.exists());
        assert_eq!(hits.lock().unwrap().len(), 1);
    }
}
