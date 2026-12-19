//! Delta / in-app update client glue.
//!
//! The production implementation lives in
//! [`aether_push::update`]: GitHub Releases check, `aether-update.json`
//! manifest validation, AEDLT001 delta apply with full-download
//! fallback, and fail-closed SHA-256 + signing-cert verification.
//! This module is the app-layer service around it: check throttling
//! (launch + every [`CHECK_INTERVAL`], never a retry loop), the
//! download destination inside app-private storage (so the file
//! provider can hand it to the system installer), and the
//! user-confirmed install intent. Silent install is not possible
//! for a normal app and is not attempted.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub use aether_push::update::{
    DELTA_MAGIC, DeltaAsset, GITHUB_API_BASE, InstalledApp, MAX_APK_BYTES, MAX_MANIFEST_BYTES,
    UPDATE_MANIFEST_NAME, UpdateAsset, UpdateClient, UpdateError, UpdateManifest, UpdateOffer,
    apk_cert_sha256_fingerprints, apply_delta, sha256_hex, verify_apk,
};

/// GitHub owner of the release repository.
pub const UPDATE_OWNER: &str = "i7m7r8";
/// GitHub release repository.
pub const UPDATE_REPO: &str = "Aether-Meshenger";
/// Minimum spacing between automatic update checks. A manual
/// check from settings always runs; a rate-limited check also
/// waits this long (GitHub's unauthenticated budget is shared).
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Subdirectory of the app data dir holding verified update APKs.
/// Must stay under the files dir the file provider serves.
pub const UPDATE_DIR: &str = "updates";

/// UI-facing state of the update service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateState {
    /// No check has run yet this session.
    Idle,
    /// A check is in flight.
    Checking,
    /// A download + verification is in flight (distinct
    /// from Checking so the UI never says "Checking for
    /// updates…" while bytes are moving).
    Downloading,
    /// Latest release is not newer than the installed build.
    UpToDate,
    /// A verified-manifest update is available to download.
    Available {
        /// Version name for display, e.g. `2.0.1`.
        version_name: String,
        /// Bytes to transfer on the chosen (delta/full) path.
        download_bytes: u64,
        /// True when the small delta path applies.
        use_delta: bool,
        /// Release notes in English, for display.
        changelog: String,
        /// Release notes in Bengali, for display (empty when the
        /// manifest predates bilingual notes).
        changelog_bn: String,
    },
    /// The APK is downloaded and verified; tapping install hands
    /// it to Android's user-confirmed installer.
    ReadyToInstall {
        /// Verified APK inside app-private storage.
        apk_path: PathBuf,
    },
    /// The last check/download failed; message is user-safe.
    Failed(String),
}

/// App-layer update service: throttled checks, verified download,
/// install hand-off. One instance lives in the app state; the
/// settings UI renders [`UpdateService::state`].
#[derive(Debug)]
pub struct UpdateService {
    client: UpdateClient,
    state: UpdateState,
    last_check: Option<SystemTime>,
    offer: Option<UpdateOffer>,
}

impl Default for UpdateService {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateService {
    /// New service with the production GitHub client.
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: UpdateClient::new(),
            state: UpdateState::Idle,
            last_check: None,
            offer: None,
        }
    }

    /// Current UI state.
    #[must_use]
    pub const fn state(&self) -> &UpdateState {
        &self.state
    }

    /// Record a failure that happened before the client could
    /// run (installed-app facts unreadable, desktop build), so
    /// the settings card shows it instead of spinning forever.
    pub fn mark_failed(&mut self, message: String) {
        self.state = UpdateState::Failed(message);
    }

    /// Whether an automatic check may run at `now` (first check
    /// always may; later ones wait [`CHECK_INTERVAL`]). A check
    /// already in flight or a downloaded update suppresses it.
    #[must_use]
    pub fn auto_check_due(&self, now: SystemTime) -> bool {
        if matches!(
            self.state,
            UpdateState::Checking | UpdateState::Downloading | UpdateState::ReadyToInstall { .. }
        ) {
            return false;
        }
        self.last_check.map_or(true, |last| {
            now.duration_since(last)
                .map_or(false, |elapsed| elapsed >= CHECK_INTERVAL)
        })
    }

    /// Check GitHub Releases for a newer build. `force` is the
    /// manual settings tap (ignores the throttle). Rate limiting
    /// is recorded as a failure state, never retried in a loop.
    ///
    /// # Errors
    ///
    /// Returns the same [`UpdateError`] recorded in the state, so
    /// the caller can log it; the UI only needs the state.
    pub async fn check(
        &mut self,
        installed: &InstalledApp,
        force: bool,
    ) -> Result<&UpdateState, UpdateError> {
        if !force && !self.auto_check_due(SystemTime::now()) {
            return Ok(&self.state);
        }
        self.state = UpdateState::Checking;
        self.last_check = Some(SystemTime::now());
        match self
            .client
            .check_latest(UPDATE_OWNER, UPDATE_REPO, installed, false)
            .await
        {
            Ok(Some(offer)) => {
                self.state = UpdateState::Available {
                    version_name: offer.manifest.version_name.clone(),
                    download_bytes: offer.download_bytes(),
                    use_delta: offer.use_delta,
                    changelog: offer.manifest.changelog.clone(),
                    changelog_bn: offer.manifest.changelog_bn.clone(),
                };
                self.offer = Some(offer);
                Ok(&self.state)
            }
            Ok(None) => {
                self.offer = None;
                self.state = UpdateState::UpToDate;
                Ok(&self.state)
            }
            Err(error) => {
                self.state = UpdateState::Failed(user_message(&error));
                Err(error)
            }
        }
    }

    /// Download and verify the offered update into
    /// `data_dir/updates/`. `installed_apk` is the installed
    /// APK's bytes (delta base); `expected_cert_sha256` is the
    /// installed signing-cert fingerprint set. Verification is
    /// fail-closed inside the client; on success the state is
    /// [`UpdateState::ReadyToInstall`].
    ///
    /// # Errors
    ///
    /// [`UpdateError::Invalid`] when no offer is pending, else
    /// the download/verification error (also recorded in state).
    pub async fn download(
        &mut self,
        data_dir: &Path,
        installed_apk: &[u8],
        expected_cert_sha256: &[String],
    ) -> Result<&UpdateState, UpdateError> {
        let Some(offer) = self.offer.clone() else {
            return Err(UpdateError::Invalid(
                "no update offer to download".to_string(),
            ));
        };
        self.state = UpdateState::Downloading;
        let destination = update_apk_path(data_dir, &offer);
        match self
            .client
            .download_and_verify(&offer, installed_apk, expected_cert_sha256, &destination)
            .await
        {
            Ok(apk_path) => {
                self.state = UpdateState::ReadyToInstall { apk_path };
                Ok(&self.state)
            }
            Err(error) => {
                self.state = UpdateState::Failed(user_message(&error));
                Err(error)
            }
        }
    }
}

/// Destination for a verified update APK: app-private storage
/// under the file provider's root, named after the release asset
/// (already validated as a bare file name by the client).
#[must_use]
pub fn update_apk_path(data_dir: &Path, offer: &UpdateOffer) -> PathBuf {
    data_dir.join(UPDATE_DIR).join(&offer.asset.file)
}

/// Hand a verified APK to Android's user-confirmed installer via
/// the file provider (`ACTION_VIEW`, APK MIME type). Requires
/// `REQUEST_INSTALL_PACKAGES` in the manifest; Android shows its
/// own confirmation and unknown-sources prompt — nothing installs
/// silently.
///
/// # Errors
///
/// A plain message when the platform hand-off is unavailable
/// (non-Android build, activity not published, no installer).
#[cfg(target_os = "android")]
pub fn install_verified_apk(data_dir: &Path, apk_path: &Path) -> Result<(), String> {
    crate::android::open_received_file(
        data_dir,
        apk_path,
        "application/vnd.android.package-archive",
    )
}

/// Non-Android builds have no system installer to hand off to;
/// the verified APK path is shown to the user instead.
///
/// # Errors
///
/// Always errors with an honest explanation.
#[cfg(not(target_os = "android"))]
pub fn install_verified_apk(_data_dir: &Path, _apk_path: &Path) -> Result<(), String> {
    Err("in-app install is Android-only; install the verified APK manually".to_string())
}

/// User-safe failure text (no URLs, no raw HTTP bodies).
fn user_message(error: &UpdateError) -> String {
    match error {
        UpdateError::RateLimited => {
            "Update check rate-limited by GitHub; try again later.".to_string()
        }
        UpdateError::Verification(_) => "Update failed verification and was discarded.".to_string(),
        UpdateError::Invalid(_) => {
            "Update metadata was invalid; nothing was installed.".to_string()
        }
        UpdateError::Http(_) | UpdateError::Rejected { .. } => {
            "Could not reach GitHub to check for updates.".to_string()
        }
        UpdateError::Storage(_) => "Could not store the downloaded update.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> UpdateOffer {
        UpdateOffer {
            manifest: UpdateManifest {
                application_id: "com.aethermesh.p2p.qzkxvm".to_string(),
                version_code: 101,
                version_name: "2.0.1".to_string(),
                tag: "v2.0.1".to_string(),
                changelog: "notes".to_string(),
                changelog_bn: "নোট".to_string(),
                assets: vec![],
            },
            asset: UpdateAsset {
                abi: "arm64-v8a".to_string(),
                file: "AetherMesh-v2.0.1-arm64-v8a.apk".to_string(),
                size: 100,
                sha256: "0".repeat(64),
                url: "https://github.com/i7m7r8/Aether-Meshenger/releases/download/v2.0.1/x.apk"
                    .to_string(),
                delta: None,
            },
            use_delta: false,
        }
    }

    #[test]
    fn auto_check_throttles_and_suppresses_in_flight() {
        let mut service = UpdateService::new();
        let now = SystemTime::now();
        assert!(service.auto_check_due(now));
        service.last_check = Some(now);
        assert!(!service.auto_check_due(now));
        assert!(service.auto_check_due(now + CHECK_INTERVAL));
        service.state = UpdateState::Checking;
        assert!(!service.auto_check_due(now + CHECK_INTERVAL));
    }

    #[test]
    fn destination_stays_under_data_dir_updates() {
        let path = update_apk_path(Path::new("/data/files"), &offer());
        assert_eq!(
            path,
            PathBuf::from("/data/files/updates/AetherMesh-v2.0.1-arm64-v8a.apk")
        );
    }

    #[test]
    fn failure_messages_are_user_safe() {
        assert!(user_message(&UpdateError::RateLimited).contains("later"));
        assert!(user_message(&UpdateError::Verification("hash".to_string())).contains("discarded"));
    }
}
