//! Our own push state.
//!
//! The app persists it in the encrypted store (audit C5: the
//! registration token and capability URL do not sit in a
//! plaintext side file). [`load_push_state`] /
//! [`save_push_state`] remain only to read (and, in tests,
//! write) the legacy `push-state.json` so first load can
//! migrate it into the store and delete it.

use std::path::{Path, PathBuf};

use aether_crypto::SecretString;
use serde::{Deserialize, Serialize};

use crate::{PushEndpoint, PushError};

/// File name of the push state in the data directory.
pub const PUSH_STATE_FILE_NAME: &str = "push-state.json";

/// Our own push registration, as persisted across launches.
///
/// A registration is identified by its `unifiedpush_token`
/// (`UUIDv4`, per the `UnifiedPush` spec — the distributor keys the
/// registration on it). The token, distributor package, and
/// endpoint are all `None` until a registration succeeds, and
/// all cleared on unregister. The FCM fields stay empty until
/// the Firebase SDK gap is closed (see `fcm::FCM_GAP`); they are
/// kept here so token storage does not need a second file later.
/// `Debug` is redacted: push tokens never print.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushState {
    /// `UnifiedPush` connection token (`UUIDv4`), if registered.
    #[serde(default)]
    pub unifiedpush_token: Option<SecretString>,
    /// Distributor package name (e.g. `io.heckel.ntfy`), if
    /// registered.
    #[serde(default)]
    pub unifiedpush_distributor: Option<String>,
    /// Distributor endpoint URL, if registered.
    #[serde(default)]
    pub unifiedpush_endpoint: Option<SecretString>,
    /// Our FCM registration token, if the SDK ever mints one.
    #[serde(default)]
    pub fcm_token: Option<SecretString>,
    /// Firebase project id for `fcm_token`, if any.
    #[serde(default)]
    pub fcm_project_id: Option<String>,
    /// GMS `WebPush` VAPID private key (base64url), generated
    /// automatically on first registration attempt.
    #[serde(default)]
    pub gms_vapid_private: Option<SecretString>,
    /// GMS `WebPush` subscription private key (base64url).
    #[serde(default)]
    pub gms_subscription_private: Option<SecretString>,
    /// GMS `WebPush` subscription auth secret (base64url).
    #[serde(default)]
    pub gms_auth_secret: Option<SecretString>,
    /// GMS registration subtype (`wp:<uuid>`), stable across
    /// re-registrations so Play services reuses the subscription.
    #[serde(default)]
    pub gms_subtype: Option<String>,
    /// GMS registration token from Play services, once the
    /// `REGISTRATION` broadcast answers.
    #[serde(default)]
    pub gms_token: Option<SecretString>,
    /// slice10: monotonic push-endpoint generation, bumped on
    /// every endpoint rotation and carried in the sealed
    /// endpoint-exchange frame so contacts never roll back to
    /// a dead token (see `rotation`).
    #[serde(default)]
    pub endpoint_generation: u64,
}

impl std::fmt::Debug for PushState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushState")
            .field("unifiedpush_token", &"[redacted]")
            .field("fcm_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl PushState {
    /// Our current push endpoint for publication (invite / DHT
    /// record), if registered. `UnifiedPush` first: it needs no
    /// sender credential. FCM only when a token exists.
    #[must_use]
    pub fn our_endpoint(&self) -> Option<PushEndpoint> {
        if let Some(url) = &self.unifiedpush_endpoint {
            let endpoint = PushEndpoint::UnifiedPush { url: url.clone() };
            if endpoint.to_user_data_string().is_some() {
                return Some(endpoint);
            }
        }
        match (&self.fcm_project_id, &self.fcm_token) {
            (Some(project_id), Some(token)) => {
                let endpoint = PushEndpoint::Fcm {
                    project_id: project_id.clone(),
                    token: token.expose_secret().into(),
                };
                if endpoint.to_user_data_string().is_some() {
                    Some(endpoint)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Whether we hold a `UnifiedPush` registration.
    #[must_use]
    pub fn is_registered(&self) -> bool {
        self.unifiedpush_token.is_some() && self.unifiedpush_endpoint.is_some()
    }

    /// Record a successful `UnifiedPush` registration.
    pub fn set_unifiedpush(&mut self, token: &str, distributor: &str, endpoint: &str) {
        self.unifiedpush_token = Some(SecretString::from(token));
        self.unifiedpush_distributor = Some(distributor.to_string());
        self.unifiedpush_endpoint = Some(SecretString::from(endpoint));
    }

    /// Record a registration *attempt*: the token and distributor
    /// are stored, the endpoint stays as it was (a re-registration
    /// with the same token keeps the old endpoint until the
    /// distributor answers `NEW_ENDPOINT`). The token is what the
    /// receiver checks incoming broadcasts against.
    pub fn set_unifiedpush_pending(&mut self, token: &str, distributor: &str) {
        self.unifiedpush_token = Some(SecretString::from(token));
        self.unifiedpush_distributor = Some(distributor.to_string());
    }

    /// Clear the registration token *and* endpoint after a
    /// `REGISTRATION_FAILED`: the spec says the token MUST be
    /// changed before the next attempt, and an endpoint issued
    /// for the rejected token is dead. The distributor is kept,
    /// so the next attempt retries against the same distributor
    /// with a fresh token.
    pub fn clear_unifiedpush_token(&mut self) {
        self.unifiedpush_token = None;
        self.unifiedpush_endpoint = None;
    }

    /// Our GMS keys, if generated.
    #[must_use]
    pub fn gms_keys(&self) -> Option<crate::GmsKeys> {
        match (
            &self.gms_vapid_private,
            &self.gms_subscription_private,
            &self.gms_auth_secret,
        ) {
            (Some(vapid), Some(subscription), Some(auth)) => Some(crate::GmsKeys {
                vapid_private: vapid.clone(),
                subscription_private: subscription.clone(),
                auth_secret: auth.clone(),
            }),
            _ => None,
        }
    }

    /// Store freshly generated GMS keys + subtype.
    pub fn set_gms_keys(&mut self, keys: &crate::GmsKeys, subtype: &str) {
        self.gms_vapid_private = Some(keys.vapid_private.clone());
        self.gms_subscription_private = Some(keys.subscription_private.clone());
        self.gms_auth_secret = Some(keys.auth_secret.clone());
        self.gms_subtype = Some(subtype.to_string());
    }

    /// Our GMS endpoint for accepted contacts (encrypted
    /// session / contact record only — never the DHT record or
    /// an invite; see [`PushEndpoint::Gms`]).
    #[must_use]
    pub fn our_gms_endpoint(&self) -> Option<PushEndpoint> {
        let keys = self.gms_keys()?;
        let token = self.gms_token.clone()?;
        let endpoint = PushEndpoint::Gms {
            token,
            vapid_private: keys.vapid_private.clone(),
            subscription_public: keys.subscription_public_b64url().ok()?,
            auth_secret: keys.auth_secret.clone(),
        };
        endpoint.to_contact_string()?;
        Some(endpoint)
    }

    /// Clear the GMS registration token (Play services refused
    /// or rotated it); keys/subtype stay for the retry.
    pub fn clear_gms_token(&mut self) {
        self.gms_token = None;
    }

    /// Clear all GMS state (notifications off).
    pub fn clear_gms(&mut self) {
        self.gms_vapid_private = None;
        self.gms_subscription_private = None;
        self.gms_auth_secret = None;
        self.gms_subtype = None;
        self.gms_token = None;
    }

    /// Our Firebase FCM endpoint, if a token was minted (only
    /// possible when `assets/firebase.properties` is present
    /// AND the Firebase SDK is dex-injected at CI time; see
    /// `fcm::FCM_GAP`). First-contact shareable as data, but a
    /// peer still cannot wake it without the project
    /// credential, so it never replaces the GMS/UP paths.
    #[must_use]
    pub fn our_fcm_endpoint(&self) -> Option<PushEndpoint> {
        let endpoint = PushEndpoint::Fcm {
            project_id: self.fcm_project_id.clone()?,
            token: self.fcm_token.clone()?,
        };
        endpoint.to_user_data_string()?;
        Some(endpoint)
    }

    /// Record a Firebase FCM registration token + project.
    pub fn set_fcm(&mut self, project_id: &str, token: &str) {
        self.fcm_project_id = Some(project_id.to_string());
        self.fcm_token = Some(SecretString::from(token));
    }

    /// Clear the Firebase FCM registration (notifications off,
    /// or the SDK reported the token dead).
    pub fn clear_fcm(&mut self) {
        self.fcm_project_id = None;
        self.fcm_token = None;
    }

    /// Clear the `UnifiedPush` registration (unregistered, or the
    /// distributor dropped us). The FCM fields are untouched.
    pub fn clear_unifiedpush(&mut self) {
        self.unifiedpush_token = None;
        self.unifiedpush_distributor = None;
        self.unifiedpush_endpoint = None;
    }
}

/// Path of the push state file in `data_dir`.
#[must_use]
pub fn push_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PUSH_STATE_FILE_NAME)
}

/// Load the push state, or the default (unregistered) when none
/// was saved.
///
/// # Errors
///
/// Returns an error when a saved state file cannot be parsed.
pub fn load_push_state(data_dir: &Path) -> Result<PushState, PushError> {
    let path = push_state_path(data_dir);
    if !path.exists() {
        return Ok(PushState::default());
    }
    let json = std::fs::read(&path)?;
    Ok(serde_json::from_slice(&json)?)
}

/// Save the push state to `push-state.json`, atomically
/// (`.tmp` sibling + rename, so a crash mid-write cannot leave
/// a truncated state file that fails to parse on next launch)
/// and, on Unix, owner-only (`0600`): the file holds the
/// registration token and capability URL.
///
/// # Errors
///
/// Returns an error when the file cannot be written.
pub fn save_push_state(data_dir: &Path, state: &PushState) -> Result<(), PushError> {
    use std::io::Write as _;
    let json = serde_json::to_vec_pretty(state)?;
    let path = push_state_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let write = (|| -> Result<(), PushError> {
        let mut file = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&json)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_state_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = PushState::default();
        assert!(!state.is_registered());
        assert_eq!(state.our_endpoint(), None);
        state.set_unifiedpush(
            "550e8400-e29b-41d4-a716-446655440000",
            "io.heckel.ntfy",
            "https://ntfy.example.com/aether-abc123",
        );
        assert!(state.is_registered());
        assert_eq!(
            state.our_endpoint().unwrap(),
            PushEndpoint::UnifiedPush {
                url: "https://ntfy.example.com/aether-abc123".into(),
            }
        );
        save_push_state(dir.path(), &state).unwrap();
        assert_eq!(load_push_state(dir.path()).unwrap(), state);
        state.clear_unifiedpush();
        assert!(!state.is_registered());
        assert_eq!(state.our_endpoint(), None);
        save_push_state(dir.path(), &state).unwrap();
        assert_eq!(load_push_state(dir.path()).unwrap(), state);
    }

    #[test]
    fn save_leaves_no_tmp_file() {
        let dir = tempfile::tempdir().unwrap();
        save_push_state(dir.path(), &PushState::default()).unwrap();
        assert!(push_state_path(dir.path()).exists());
        assert!(!dir.path().join("push-state.json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(push_state_path(dir.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn missing_state_file_loads_as_unregistered() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_push_state(dir.path()).unwrap(), PushState::default());
    }
}
