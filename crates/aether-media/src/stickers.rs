//! Sticker packs: install a pack from a pack file, list and
//! uninstall packs, and send a sticker from a pack.
//!
//! Packs are local-first — a pack is installed from a received
//! pack file or from the bundled pack — never fetched from a
//! server. A pack is a [`StickerPackManifest`] (JSON): metadata
//! plus the list of stickers, each identified by the BLAKE3 hash
//! of its image bytes. That hash is the sticker's media id: it is
//! the same id a [`aether_store::records::MediaRecord`] carries
//! for the blob ("also the blob content hash in v1"), so a sticker
//! received over P2P and a sticker from the bundled pack resolve
//! through the same media lookup.
//!
//! # Bundled pack
//!
//! The app ships eight 256x256 PNG stickers under
//! `crates/aether-app/assets/stickers/` (`smile`, `heart`, `star`,
//! `moon`, `rocket`, `leaf`, `wave`, `bolt`). [`bundled_pack`]
//! registers them as pack `"aether-classic"` with their real
//! BLAKE3 media ids (verified against the files on disk when this
//! module was written); the app resolves those ids to the bundled
//! PNG bytes at send time (see `INTEGRATION-media.md`).
//!
//! # Sending
//!
//! [`StickerPackStore::send_sticker`] validates that the pack is
//! installed and contains the sticker, and returns a
//! [`StickerSend`] with the `pack_id` and `media_id`. The app
//! sends it through the existing media path —
//! `send_media_bytes(state, file_name, bytes, "sticker", path)`
//! with the sticker's PNG bytes — and the in-memory message kind
//! is `MessageKind::Sticker { pack_id: Some(pack_id), media_id }`
//! (see `INTEGRATION-media.md` for the exact wiring).
//!
//! # Persistence
//!
//! [`StickerPackStore`] is the in-memory registry. There is no
//! `put_sticker_pack` / `list_sticker_packs` API in `aether-store`
//! yet, so installed packs do not survive a restart until the
//! coordinator adds that store API (see `INTEGRATION-media.md`);
//! the store's `StickerPackRecord` is already the persisted shape,
//! so the registry hands the coordinator exactly what to persist.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_store::records::StickerPackRecord;
use serde::{Deserialize, Serialize};

use crate::{MediaError, Result};

/// Pack id of the bundled sticker pack.
pub const BUNDLED_PACK_ID: &str = "aether-classic";

/// Display name of the bundled sticker pack.
pub const BUNDLED_PACK_NAME: &str = "aether classic";

/// Kind string the app's media path stores for a sticker
/// (`MediaRecord.kind` / `MessageRecord.kind`).
pub const STICKER_KIND: &str = "sticker";

/// One bundled sticker: file name under
/// `crates/aether-app/assets/stickers/`, its BLAKE3 media id, and
/// its MIME type. The hashes were computed from the shipped PNG
/// files; a sticker whose bytes change gets a new media id.
pub const BUNDLED_STICKERS: &[(&str, &str, &str)] = &[
    (
        "smile.png",
        "5d88b1c535e95b34b71d84af11bbcf47db879143643752b80582e349cac79cdf",
        "image/png",
    ),
    (
        "heart.png",
        "5208bd4424ccd334e38ec2288162a4b3459e0e3b4dba9222c059f1414822a2f0",
        "image/png",
    ),
    (
        "star.png",
        "4377366e6400cf0f15f391f2518681dd78893e18df37ea8cc9be801e743c5cd4",
        "image/png",
    ),
    (
        "moon.png",
        "dd7fc0e86330696fb7068c0da0290abc43f67fd1e18c0585b7c3fdfd8741d2e3",
        "image/png",
    ),
    (
        "rocket.png",
        "74a5f4af4d180cbeb6f4b2a075d0543810e43455a8bb532d083f71c8b6b1c1c0",
        "image/png",
    ),
    (
        "leaf.png",
        "8b88b32ff3870f9e22d867cf193f74d88b378d555553d0e46edae833947f2f8e",
        "image/png",
    ),
    (
        "wave.png",
        "f688a6d9d2b69d5e8f10ed4bc450d073310de2a6c4e14501acaa926e791cfa3d",
        "image/png",
    ),
    (
        "bolt.png",
        "63ae2b3aace6b081cf0fd7ffe3a904a3d941935722dc64691cff3d064f5a2171",
        "image/png",
    ),
];

/// One sticker inside a pack file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StickerEntry {
    /// Media id of the sticker: the BLAKE3 hash of its image
    /// bytes.
    pub media_id: String,
    /// File name of the sticker image, for display and for the
    /// media record.
    pub file_name: String,
    /// MIME type of the sticker image, if known.
    #[serde(default)]
    pub mime_type: Option<String>,
}

/// A sticker pack file: metadata plus the list of stickers, in
/// display order. Serialised as JSON; a received pack file is
/// one of these, and the bundled pack is built from
/// [`BUNDLED_STICKERS`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StickerPackManifest {
    /// Pack id (stable, e.g. `"aether-classic"`).
    pub pack_id: String,
    /// Display name.
    pub name: String,
    /// Pack author, if known.
    #[serde(default)]
    pub author: Option<String>,
    /// Stickers in display order.
    pub stickers: Vec<StickerEntry>,
}

impl StickerPackManifest {
    /// Validate the manifest: a usable pack id and name, at
    /// least one sticker, and unique, non-empty media ids and
    /// file names.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when any check fails.
    pub fn validate(&self) -> Result<()> {
        validate_pack_id(&self.pack_id)?;
        if self.name.trim().is_empty() {
            return Err(MediaError::Invalid(
                "sticker pack name must not be empty".to_string(),
            ));
        }
        if self.stickers.is_empty() {
            return Err(MediaError::Invalid(
                "sticker pack has no stickers".to_string(),
            ));
        }
        let mut seen: Vec<&str> = Vec::new();
        for sticker in &self.stickers {
            if sticker.media_id.trim().is_empty() {
                return Err(MediaError::Invalid(
                    "sticker media id must not be empty".to_string(),
                ));
            }
            if sticker.file_name.trim().is_empty() {
                return Err(MediaError::Invalid(
                    "sticker file name must not be empty".to_string(),
                ));
            }
            if seen.contains(&sticker.media_id.as_str()) {
                return Err(MediaError::Invalid(format!(
                    "sticker pack repeats media id {}",
                    sticker.media_id
                )));
            }
            seen.push(sticker.media_id.as_str());
        }
        Ok(())
    }

    /// Media ids of the pack's stickers, in display order.
    #[must_use]
    pub fn media_ids(&self) -> Vec<String> {
        self.stickers
            .iter()
            .map(|sticker| sticker.media_id.clone())
            .collect()
    }
}

/// Pack ids are stable identifiers: non-empty, ASCII letters,
/// digits, `-` and `_` only.
fn validate_pack_id(pack_id: &str) -> Result<()> {
    if pack_id.is_empty()
        || !pack_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(MediaError::Invalid(format!(
            "sticker pack id must be non-empty ASCII letters, digits, '-' or '_', got {pack_id:?}"
        )));
    }
    Ok(())
}

/// Unix millis now, for `installed_millis`.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Parse a pack file (JSON [`StickerPackManifest`]) and validate
/// it.
///
/// # Errors
///
/// Returns [`MediaError::Invalid`] when the JSON does not parse
/// or the manifest fails validation.
pub fn parse_pack_manifest(json: &str) -> Result<StickerPackManifest> {
    let manifest: StickerPackManifest = serde_json::from_str(json)
        .map_err(|e| MediaError::Invalid(format!("sticker pack file is not valid JSON: {e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

/// Install a pack from its manifest: validate it and build the
/// [`StickerPackRecord`] to persist (installed now).
///
/// # Errors
///
/// Returns [`MediaError::Invalid`] when the manifest fails
/// validation.
pub fn install_pack(manifest: &StickerPackManifest) -> Result<StickerPackRecord> {
    manifest.validate()?;
    Ok(StickerPackRecord {
        pack_id: manifest.pack_id.clone(),
        name: manifest.name.clone(),
        author: manifest.author.clone(),
        sticker_media_ids: manifest.media_ids(),
        installed_millis: now_millis(),
    })
}

/// Install a pack from a pack file's JSON bytes.
///
/// # Errors
///
/// Returns [`MediaError::Invalid`] when the JSON does not parse
/// or the manifest fails validation.
pub fn install_pack_json(json: &str) -> Result<StickerPackRecord> {
    let manifest = parse_pack_manifest(json)?;
    install_pack(&manifest)
}

/// The bundled pack's manifest, built from
/// [`BUNDLED_STICKERS`]: pack `"aether-classic"`, author
/// `"aether"`, the eight shipped PNG stickers in display order.
#[must_use]
pub fn bundled_pack_manifest() -> StickerPackManifest {
    StickerPackManifest {
        pack_id: BUNDLED_PACK_ID.to_string(),
        name: BUNDLED_PACK_NAME.to_string(),
        author: Some("aether".to_string()),
        stickers: BUNDLED_STICKERS
            .iter()
            .map(|(file_name, media_id, mime_type)| StickerEntry {
                media_id: (*media_id).to_string(),
                file_name: (*file_name).to_string(),
                mime_type: Some((*mime_type).to_string()),
            })
            .collect(),
    }
}

/// The bundled pack as an installed record (installed now).
///
/// # Panics
///
/// Panics only if the bundled manifest is invalid, which cannot
/// happen: it is built from the `BUNDLED_STICKERS` constant and
/// covered by `bundled_pack_matches_shipped_assets`.
#[must_use]
pub fn bundled_pack() -> StickerPackRecord {
    install_pack(&bundled_pack_manifest())
        .expect("the bundled sticker pack manifest is valid by construction")
}

/// A sticker ready to send: the pack it came from and its media
/// id. The app turns this into `MessageKind::Sticker {
/// pack_id: Some(pack_id), media_id }` and sends the sticker's
/// bytes through the media path with kind [`STICKER_KIND`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StickerSend {
    /// Pack id the sticker came from, if any.
    pack_id: Option<String>,
    /// Media id of the sticker (BLAKE3 hash of its bytes).
    media_id: String,
}

impl StickerSend {
    /// Pack id the sticker came from, if any.
    #[must_use]
    pub fn pack_id(&self) -> Option<&str> {
        self.pack_id.as_deref()
    }

    /// Media id of the sticker.
    #[must_use]
    pub fn media_id(&self) -> &str {
        &self.media_id
    }

    /// Kind string for the app's media path (see
    /// [`STICKER_KIND`]).
    #[must_use]
    pub fn transfer_kind(&self) -> &'static str {
        STICKER_KIND
    }
}

/// Registry of installed sticker packs: install, list,
/// uninstall, and send. Packs are kept in install order;
/// [`Self::list_packs`] returns them oldest first.
#[derive(Clone, Debug, Default)]
pub struct StickerPackStore {
    packs: Vec<StickerPackRecord>,
    /// File name per media id, for the send path's file name
    /// (the record only carries media ids).
    file_names: HashMap<String, String>,
}

impl StickerPackStore {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a pack record. The bundled pack is installed with
    /// [`Self::install_bundled`].
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when a pack with the same
    /// id is already installed (uninstall it first to replace
    /// it) or the record has no stickers.
    pub fn install(&mut self, record: StickerPackRecord) -> Result<()> {
        if self.packs.iter().any(|pack| pack.pack_id == record.pack_id) {
            return Err(MediaError::Invalid(format!(
                "sticker pack {} is already installed",
                record.pack_id
            )));
        }
        if record.sticker_media_ids.is_empty() {
            return Err(MediaError::Invalid(
                "sticker pack has no stickers".to_string(),
            ));
        }
        self.packs.push(record);
        Ok(())
    }

    /// Install a pack from its manifest, remembering each
    /// sticker's file name for the send path.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the manifest fails
    /// validation or the pack is already installed.
    pub fn install_manifest(&mut self, manifest: &StickerPackManifest) -> Result<()> {
        let record = install_pack(manifest)?;
        for sticker in &manifest.stickers {
            self.file_names
                .insert(sticker.media_id.clone(), sticker.file_name.clone());
        }
        self.install(record)
    }

    /// Install the bundled pack (`"aether-classic"`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the pack is already
    /// installed.
    pub fn install_bundled(&mut self) -> Result<()> {
        self.install_manifest(&bundled_pack_manifest())
    }

    /// Installed packs, oldest first.
    #[must_use]
    pub fn list_packs(&self) -> Vec<StickerPackRecord> {
        self.packs.clone()
    }

    /// The installed pack with this id, if any.
    #[must_use]
    pub fn get_pack(&self, pack_id: &str) -> Option<&StickerPackRecord> {
        self.packs.iter().find(|pack| pack.pack_id == pack_id)
    }

    /// Whether the pack is installed.
    #[must_use]
    pub fn is_installed(&self, pack_id: &str) -> bool {
        self.get_pack(pack_id).is_some()
    }

    /// Uninstall a pack. Returns `true` when a pack was removed.
    pub fn uninstall_pack(&mut self, pack_id: &str) -> bool {
        let Some(index) = self.packs.iter().position(|pack| pack.pack_id == pack_id) else {
            return false;
        };
        let removed = self.packs.remove(index);
        for media_id in removed.sticker_media_ids {
            self.file_names.remove(&media_id);
        }
        true
    }

    /// Uninstall a user-installed pack. The bundled pack
    /// (`"aether-classic"`) is protected: it always stays
    /// installed, so uninstalling it is an error, never a
    /// removal. Returns `Ok(true)` when a pack was removed and
    /// `Ok(false)` when no pack with that id is installed.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the pack id is the
    /// bundled pack's.
    pub fn uninstall_user_pack(&mut self, pack_id: &str) -> Result<bool> {
        if pack_id == BUNDLED_PACK_ID {
            return Err(MediaError::Invalid(
                "the bundled aether classic pack cannot be uninstalled".to_string(),
            ));
        }
        Ok(self.uninstall_pack(pack_id))
    }

    /// File name recorded for a sticker's media id, if the pack
    /// it came from was installed through a manifest.
    #[must_use]
    pub fn file_name_for(&self, media_id: &str) -> Option<&str> {
        self.file_names.get(media_id).map(String::as_str)
    }

    /// Validate a sticker send: the pack must be installed and
    /// contain the sticker. Returns the [`StickerSend`] the app
    /// turns into `MessageKind::Sticker`.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the pack is not
    /// installed or does not contain the sticker.
    pub fn send_sticker(&self, pack_id: &str, media_id: &str) -> Result<StickerSend> {
        let Some(pack) = self.get_pack(pack_id) else {
            return Err(MediaError::Invalid(format!(
                "sticker pack {pack_id} is not installed"
            )));
        };
        if !pack.sticker_media_ids.iter().any(|id| id == media_id) {
            return Err(MediaError::Invalid(format!(
                "sticker {media_id} is not in pack {pack_id}"
            )));
        }
        Ok(StickerSend {
            pack_id: Some(pack_id.to_string()),
            media_id: media_id.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_json() -> String {
        serde_json::json!({
            "pack_id": "test-pack",
            "name": "Test Pack",
            "author": "tester",
            "stickers": [
                {"media_id": "aaa", "file_name": "a.png", "mime_type": "image/png"},
                {"media_id": "bbb", "file_name": "b.png"}
            ]
        })
        .to_string()
    }

    #[test]
    fn manifest_parse_and_install() {
        let manifest = parse_pack_manifest(&manifest_json()).unwrap();
        assert_eq!(manifest.pack_id, "test-pack");
        assert_eq!(manifest.name, "Test Pack");
        assert_eq!(manifest.author.as_deref(), Some("tester"));
        assert_eq!(manifest.stickers.len(), 2);
        assert_eq!(manifest.media_ids(), vec!["aaa", "bbb"]);
        let record = install_pack(&manifest).unwrap();
        assert_eq!(record.pack_id, "test-pack");
        assert_eq!(record.sticker_media_ids, vec!["aaa", "bbb"]);
        assert!(record.installed_millis > 0);
        // JSON round-trip: the manifest serialises back to the
        // same shape it parsed from.
        let again: StickerPackManifest =
            serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap();
        assert_eq!(again, manifest);
    }

    #[test]
    fn manifest_validation_rejects_bad_packs() {
        // Bad JSON.
        assert!(parse_pack_manifest("{not json").is_err());
        // Empty pack id / bad characters.
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.pack_id = String::new();
        assert!(manifest.validate().is_err());
        manifest.pack_id = "bad id!".to_string();
        assert!(manifest.validate().is_err());
        // Empty name.
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.name = "   ".to_string();
        assert!(manifest.validate().is_err());
        // No stickers.
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.stickers.clear();
        assert!(manifest.validate().is_err());
        // Duplicate media id.
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.stickers.push(StickerEntry {
            media_id: "aaa".to_string(),
            file_name: "c.png".to_string(),
            mime_type: None,
        });
        assert!(manifest.validate().is_err());
        // Empty media id / file name.
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.stickers[0].media_id = String::new();
        assert!(manifest.validate().is_err());
        let mut manifest = parse_pack_manifest(&manifest_json()).unwrap();
        manifest.stickers[0].file_name = String::new();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn store_install_list_uninstall() {
        let mut store = StickerPackStore::new();
        assert_eq!(store.list_packs().len(), 0);
        store.install_bundled().unwrap();
        assert!(store.is_installed(BUNDLED_PACK_ID));
        assert_eq!(store.list_packs().len(), 1);
        // Reinstalling the same pack is an error, never a silent
        // overwrite.
        assert!(store.install_bundled().is_err());
        // Install a second pack from JSON.
        let record = install_pack_json(&manifest_json()).unwrap();
        store.install(record).unwrap();
        assert_eq!(store.list_packs().len(), 2);
        assert!(store.uninstall_pack("test-pack"));
        assert!(!store.is_installed("test-pack"));
        assert_eq!(store.list_packs().len(), 1);
        // Uninstalling a pack that is not there is a no-op.
        assert!(!store.uninstall_pack("test-pack"));
        assert!(!store.uninstall_pack("no-such-pack"));
    }

    #[test]
    fn uninstall_user_pack_protects_bundled() {
        let mut store = StickerPackStore::new();
        store.install_bundled().unwrap();
        let record = install_pack_json(&manifest_json()).unwrap();
        store.install(record).unwrap();
        assert_eq!(store.list_packs().len(), 2);
        // A user-installed pack uninstalls and its stickers stop
        // sending; the file-name map is cleaned up too.
        assert!(store.uninstall_user_pack("test-pack").unwrap());
        assert!(!store.is_installed("test-pack"));
        assert!(store.send_sticker("test-pack", "aaa").is_err());
        assert_eq!(store.file_name_for("aaa"), None);
        // Uninstalling it again is a no-op, not an error.
        assert!(!store.uninstall_user_pack("test-pack").unwrap());
        assert!(!store.uninstall_user_pack("no-such-pack").unwrap());
        // The bundled pack cannot be uninstalled through this
        // path: it stays installed and keeps sending.
        assert!(store.uninstall_user_pack(BUNDLED_PACK_ID).is_err());
        assert!(store.is_installed(BUNDLED_PACK_ID));
        assert!(
            store
                .send_sticker(BUNDLED_PACK_ID, BUNDLED_STICKERS[0].1)
                .is_ok()
        );
        assert_eq!(store.list_packs().len(), 1);
    }

    #[test]
    fn bundled_pack_matches_shipped_assets() {
        let manifest = bundled_pack_manifest();
        assert_eq!(manifest.pack_id, BUNDLED_PACK_ID);
        assert_eq!(manifest.name, BUNDLED_PACK_NAME);
        assert_eq!(manifest.stickers.len(), 8);
        // Every bundled sticker has a distinct media id and a
        // PNG file name; the manifest validates.
        manifest.validate().unwrap();
        let record = bundled_pack();
        assert_eq!(record.pack_id, BUNDLED_PACK_ID);
        assert_eq!(record.sticker_media_ids.len(), 8);
        assert!(record.installed_millis > 0);
        // Every media id is the real BLAKE3 hash of the shipped
        // file: hash each PNG on disk and compare.
        for (file_name, media_id, _) in BUNDLED_STICKERS {
            let bytes =
                std::fs::read(format!("../aether-app/assets/stickers/{file_name}")).unwrap();
            assert_eq!(
                media_id,
                &blake3::hash(&bytes).to_hex().to_string(),
                "bundled {file_name} media id must be its BLAKE3 hash"
            );
        }
    }

    #[test]
    fn send_sticker_validates_membership() {
        let mut store = StickerPackStore::new();
        store.install_bundled().unwrap();
        let first = BUNDLED_STICKERS[0];
        let send = store.send_sticker(BUNDLED_PACK_ID, first.1).unwrap();
        assert_eq!(send.pack_id(), Some(BUNDLED_PACK_ID));
        assert_eq!(send.media_id(), first.1);
        assert_eq!(send.transfer_kind(), "sticker");
        // File name is remembered from the manifest.
        assert_eq!(store.file_name_for(first.1), Some(first.0));
        // Unknown pack, and a sticker from another pack, fail.
        assert!(store.send_sticker("no-such-pack", first.1).is_err());
        assert!(
            store
                .send_sticker(BUNDLED_PACK_ID, "not-a-sticker")
                .is_err()
        );
        // After uninstall, sending fails too.
        assert!(store.uninstall_pack(BUNDLED_PACK_ID));
        assert!(store.send_sticker(BUNDLED_PACK_ID, first.1).is_err());
        assert_eq!(store.file_name_for(first.1), None);
    }
}
