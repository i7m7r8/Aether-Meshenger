//! slice14: installed-plugin registry — install/upgrade/
//! uninstall, grants with expiry + revocation epoch, audit
//! log and encrypted per-plugin storage/preferences.
//!
//! The serialisable [`PluginRegistryState`] is what the app
//! persists inside its encrypted store. It contains the
//! signed package bytes (hex) so every load re-verifies the
//! signature and file hashes instead of trusting a cached
//! extraction, plus grants and AEAD-encrypted KV values.
//! Preference/storage plaintext never appears in the state,
//! the audit log or any error message.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use aether_messaging::transfer_control::{PluginCapability, PluginGrantBook, PluginManifest};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::package::{InstallPreview, SignedPackage, capability_diff, verify_package};
use crate::{
    MAX_AUDIT_ENTRIES, MAX_KV_KEY_BYTES, MAX_KV_VALUE_BYTES, MAX_PREFS_BYTES, MAX_STORAGE_BYTES,
    PluginError, Result, hex_decode, hex_encode,
};

/// One user grant. Conversation-scoped capabilities carry
/// the conversation id; others must not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// Granted capability.
    pub capability: PluginCapability,
    /// Conversation for conversation-scoped capabilities.
    pub conversation: Option<String>,
    /// Expiry (unix millis); `None` = until revoked.
    pub expires_at_ms: Option<u64>,
    /// Revocation epoch this grant was issued in. Grants
    /// from an older epoch (stale snapshot/restore) are
    /// denied even if they were never individually revoked.
    pub epoch: u64,
}

/// Audit event kinds. Content is never recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// Package installed (disabled).
    Install,
    /// Package upgraded (re-disabled).
    Upgrade,
    /// Plugin and all its data deleted.
    Uninstall,
    /// User enabled the plugin.
    Enable,
    /// User disabled the plugin.
    Disable,
    /// Capability granted.
    Grant,
    /// Capability revoked.
    Revoke,
    /// Plugin sent a message (attributed).
    Send,
    /// Plugin edited a message (attributed).
    Edit,
    /// Observed message delivered to the plugin.
    ObserveDelivered,
    /// Host call denied by the capability gate.
    HostDenied,
    /// Guest trapped; plugin auto-disabled.
    Trap,
}

/// One audit entry: who (plugin + author), what, where —
/// never message or preference content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unix millis.
    pub at_ms: u64,
    /// Plugin id.
    pub plugin_id: String,
    /// Pinned author fingerprint.
    pub author_fingerprint_hex: String,
    /// What happened.
    pub kind: AuditKind,
    /// Capability involved, if any.
    pub capability: Option<PluginCapability>,
    /// Conversation involved, if any.
    pub conversation: Option<String>,
}

/// Attribution the UI must show on plugin-sent/edited
/// content, so it can never pass as the user's own typing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginAttribution {
    /// Plugin id.
    pub plugin_id: String,
    /// Plugin display name from the signed manifest.
    pub plugin_name: String,
    /// Pinned author fingerprint.
    pub author_fingerprint_hex: String,
}

/// One installed plugin as persisted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledPlugin {
    /// Signed manifest (re-verified from the package on load).
    pub manifest: PluginManifest,
    /// Whole signed package, hex. Re-verified before every run.
    pub package_hex: String,
    /// BLAKE3 of the package at install time (pin).
    pub package_blake3_hex: String,
    /// Master enable switch; installs/upgrades start disabled.
    pub enabled: bool,
    /// Current revocation epoch.
    pub revocation_epoch: u64,
    /// User grants (default-deny: empty at install).
    pub grants: Vec<GrantRecord>,
    /// Encrypted storage values by key (hex ciphertext).
    pub storage: BTreeMap<String, String>,
    /// Encrypted preference values by key (hex ciphertext).
    pub prefs: BTreeMap<String, String>,
    /// Install time (unix millis).
    pub installed_at_ms: u64,
}

impl InstalledPlugin {
    /// Whether the manifest declares both observe and send.
    #[must_use]
    pub fn exfiltration_warning(&self) -> bool {
        exfiltration_risk(&self.manifest.capabilities)
    }

    /// Effective grant book at `now_ms`: enabled state plus
    /// unexpired, current-epoch grants only. This is the
    /// book every `allows()` check runs against.
    #[must_use]
    pub fn effective_grant_book(&self, now_ms: u64) -> PluginGrantBook {
        let mut book = PluginGrantBook {
            enabled: self.enabled,
            ..PluginGrantBook::default()
        };
        for grant in &self.grants {
            if grant.epoch != self.revocation_epoch {
                continue;
            }
            if grant.expires_at_ms.is_some_and(|expiry| now_ms >= expiry) {
                continue;
            }
            book.grant(grant.capability, grant.conversation.as_deref());
        }
        book
    }

    /// Whether both observe and send are effectively granted
    /// for `conversation` right now (the exfiltration pair).
    #[must_use]
    pub fn exfiltration_granted(&self, conversation: &str, now_ms: u64) -> bool {
        let book = self.effective_grant_book(now_ms);
        book.allows(
            &self.manifest,
            PluginCapability::ChatObserve,
            Some(conversation),
        ) && book.allows(
            &self.manifest,
            PluginCapability::ChatSend,
            Some(conversation),
        )
    }
}

/// True when a capability set contains the observe+send
/// exfiltration pair.
#[must_use]
pub fn exfiltration_risk(capabilities: &BTreeSet<PluginCapability>) -> bool {
    capabilities.contains(&PluginCapability::ChatObserve)
        && capabilities.contains(&PluginCapability::ChatSend)
}

/// Serialisable registry state (persist inside the app's
/// encrypted store; contains no plaintext plugin data).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PluginRegistryState {
    /// Installed plugins by id.
    pub plugins: BTreeMap<String, InstalledPlugin>,
    /// Bounded audit log, oldest first.
    pub audit: Vec<AuditEntry>,
}

/// Live control shared with a running instance: disabling,
/// revoking or uninstalling mid-run is seen by the very
/// next host call, not just the next load.
#[derive(Debug)]
pub(crate) struct PluginControl {
    pub enabled: AtomicBool,
    pub epoch: AtomicU64,
}

/// The registry: persisted state + host master key for
/// per-plugin KV encryption + live controls.
pub struct PluginRegistry {
    pub(crate) state: PluginRegistryState,
    master_key: Zeroizing<[u8; 32]>,
    controls: HashMap<String, Arc<PluginControl>>,
}

impl PluginRegistry {
    /// Open a registry over persisted state. `master_key`
    /// is host secret material (the app derives it from its
    /// store key); it never leaves this struct.
    #[must_use]
    pub fn new(state: PluginRegistryState, master_key: Zeroizing<[u8; 32]>) -> Self {
        let controls = state
            .plugins
            .iter()
            .map(|(id, plugin)| {
                (
                    id.clone(),
                    Arc::new(PluginControl {
                        enabled: AtomicBool::new(plugin.enabled),
                        epoch: AtomicU64::new(plugin.revocation_epoch),
                    }),
                )
            })
            .collect();
        Self {
            state,
            master_key,
            controls,
        }
    }

    /// State to persist (after any mutation).
    #[must_use]
    pub fn state(&self) -> &PluginRegistryState {
        &self.state
    }

    /// Consume into the state to persist.
    #[must_use]
    pub fn into_state(self) -> PluginRegistryState {
        self.state
    }

    /// Installed plugins, id order.
    #[must_use]
    pub fn installed(&self) -> Vec<&InstalledPlugin> {
        self.state.plugins.values().collect()
    }

    /// One installed plugin by id.
    #[must_use]
    pub fn get(&self, plugin_id: &str) -> Option<&InstalledPlugin> {
        self.state.plugins.get(plugin_id)
    }

    /// Audit log, oldest first.
    #[must_use]
    pub fn audit(&self) -> &[AuditEntry] {
        &self.state.audit
    }

    pub(crate) fn control(&self, plugin_id: &str) -> Option<Arc<PluginControl>> {
        self.controls.get(plugin_id).cloned()
    }

    pub(crate) fn record(
        &mut self,
        at_ms: u64,
        plugin_id: &str,
        author_fingerprint_hex: &str,
        kind: AuditKind,
        capability: Option<PluginCapability>,
        conversation: Option<&str>,
    ) {
        self.state.audit.push(AuditEntry {
            at_ms,
            plugin_id: plugin_id.to_string(),
            author_fingerprint_hex: author_fingerprint_hex.to_string(),
            kind,
            capability,
            conversation: conversation.map(str::to_string),
        });
        if self.state.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.state.audit.len() - MAX_AUDIT_ENTRIES;
            self.state.audit.drain(..excess);
        }
    }

    /// Verify a package and build the install preview
    /// (fingerprint, capability diff, warnings). Changes no
    /// state; the UI shows this before the user confirms.
    ///
    /// # Errors
    /// On any package verification failure.
    pub fn preview(&self, package_bytes: &[u8]) -> Result<InstallPreview> {
        let package = verify_package(package_bytes)?;
        Ok(self.preview_of(&package))
    }

    fn preview_of(&self, package: &SignedPackage) -> InstallPreview {
        let manifest = package.manifest();
        let installed = self.state.plugins.get(&manifest.id);
        InstallPreview {
            author_fingerprint_hex: manifest.author_fingerprint_hex.clone(),
            capability_diff: capability_diff(
                installed.map(|plugin| &plugin.manifest.capabilities),
                &manifest.capabilities,
            ),
            is_upgrade: installed.is_some(),
            author_changed: installed.is_some_and(|plugin| {
                !plugin
                    .manifest
                    .author_fingerprint_hex
                    .eq_ignore_ascii_case(&manifest.author_fingerprint_hex)
            }),
            exfiltration_warning: exfiltration_risk(&manifest.capabilities),
            manifest: manifest.clone(),
        }
    }

    /// Install a verified package DISABLED with no grants,
    /// or upgrade in place (same author only, no downgrade,
    /// added capabilities need `confirm_capability_diff`,
    /// grants for dropped capabilities are pruned, added
    /// capabilities are never auto-granted, plugin is
    /// re-disabled and the revocation epoch bumps).
    ///
    /// # Errors
    /// On verification failure, author change (a new plugin:
    /// uninstall first), downgrade, or unconfirmed
    /// capability additions.
    pub fn install(
        &mut self,
        package_bytes: &[u8],
        confirm_capability_diff: bool,
        now_ms: u64,
    ) -> Result<InstallPreview> {
        let package = verify_package(package_bytes)?;
        let preview = self.preview_of(&package);
        let manifest = package.manifest().clone();
        if preview.author_changed {
            return Err(PluginError::AuthorChanged(manifest.id.clone()));
        }
        if preview.is_upgrade {
            let installed = &self.state.plugins[&manifest.id];
            if version_key(&manifest.version) < version_key(&installed.manifest.version) {
                return Err(PluginError::Downgrade {
                    installed: installed.manifest.version.clone(),
                    offered: manifest.version.clone(),
                });
            }
            if !preview.capability_diff.added.is_empty() && !confirm_capability_diff {
                return Err(PluginError::CapabilityDiffUnconfirmed);
            }
        }
        let fingerprint = manifest.author_fingerprint_hex.clone();
        let id = manifest.id.clone();
        let kind = if preview.is_upgrade {
            AuditKind::Upgrade
        } else {
            AuditKind::Install
        };
        match self.state.plugins.get_mut(&id) {
            Some(existing) => {
                existing.manifest = manifest;
                existing.package_hex = hex_encode(package_bytes);
                existing.package_blake3_hex = package.package_blake3_hex().to_string();
                existing.enabled = false;
                existing.revocation_epoch = existing.revocation_epoch.saturating_add(1);
                let epoch = existing.revocation_epoch;
                existing
                    .grants
                    .retain(|grant| existing.manifest.capabilities.contains(&grant.capability));
                for grant in &mut existing.grants {
                    grant.epoch = epoch;
                }
            }
            None => {
                self.state.plugins.insert(
                    id.clone(),
                    InstalledPlugin {
                        manifest,
                        package_hex: hex_encode(package_bytes),
                        package_blake3_hex: package.package_blake3_hex().to_string(),
                        enabled: false,
                        revocation_epoch: 0,
                        grants: Vec::new(),
                        storage: BTreeMap::new(),
                        prefs: BTreeMap::new(),
                        installed_at_ms: now_ms,
                    },
                );
            }
        }
        self.sync_control(&id);
        self.record(now_ms, &id, &fingerprint, kind, None, None);
        Ok(preview)
    }

    /// Delete a plugin and all of its data: package, grants,
    /// encrypted storage and preferences. One content-free
    /// audit entry remains.
    ///
    /// # Errors
    /// If the plugin is not installed.
    pub fn uninstall(&mut self, plugin_id: &str, now_ms: u64) -> Result<()> {
        let removed = self
            .state
            .plugins
            .remove(plugin_id)
            .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))?;
        if let Some(control) = self.controls.remove(plugin_id) {
            control.enabled.store(false, Ordering::SeqCst);
            control.epoch.fetch_add(1, Ordering::SeqCst);
        }
        self.record(
            now_ms,
            plugin_id,
            &removed.manifest.author_fingerprint_hex,
            AuditKind::Uninstall,
            None,
            None,
        );
        Ok(())
    }

    /// Enable or disable. Disabling bumps the revocation
    /// epoch so any in-flight run fails its next host call.
    ///
    /// # Errors
    /// If the plugin is not installed.
    pub fn set_enabled(&mut self, plugin_id: &str, enabled: bool, now_ms: u64) -> Result<()> {
        let plugin = self.plugin_mut(plugin_id)?;
        plugin.enabled = enabled;
        if !enabled {
            plugin.revocation_epoch = plugin.revocation_epoch.saturating_add(1);
            let epoch = plugin.revocation_epoch;
            for grant in &mut plugin.grants {
                grant.epoch = epoch;
            }
        }
        let fingerprint = plugin.manifest.author_fingerprint_hex.clone();
        self.sync_control(plugin_id);
        self.record(
            now_ms,
            plugin_id,
            &fingerprint,
            if enabled {
                AuditKind::Enable
            } else {
                AuditKind::Disable
            },
            None,
            None,
        );
        Ok(())
    }

    /// Grant a declared capability, optionally expiring.
    /// Conversation-scoped capabilities require a
    /// conversation; others refuse one, so a grant can never
    /// be wider than the user picked.
    ///
    /// # Errors
    /// If not installed, undeclared, mis-scoped, or the
    /// expiry is already in the past.
    pub fn grant(
        &mut self,
        plugin_id: &str,
        capability: PluginCapability,
        conversation: Option<&str>,
        expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<()> {
        if capability.is_conversation_scoped() != conversation.is_some() {
            return Err(PluginError::Denied(
                "grant scope does not match the capability".into(),
            ));
        }
        if expires_at_ms.is_some_and(|expiry| expiry <= now_ms) {
            return Err(PluginError::Denied("grant already expired".into()));
        }
        let plugin = self.plugin_mut(plugin_id)?;
        if !plugin.manifest.capabilities.contains(&capability) {
            return Err(PluginError::Denied(
                "capability not declared in the signed manifest".into(),
            ));
        }
        let epoch = plugin.revocation_epoch;
        plugin.grants.retain(|grant| {
            !(grant.capability == capability && grant.conversation.as_deref() == conversation)
        });
        plugin.grants.push(GrantRecord {
            capability,
            conversation: conversation.map(str::to_string),
            expires_at_ms,
            epoch,
        });
        let fingerprint = plugin.manifest.author_fingerprint_hex.clone();
        self.record(
            now_ms,
            plugin_id,
            &fingerprint,
            AuditKind::Grant,
            Some(capability),
            conversation,
        );
        Ok(())
    }

    /// Revoke a capability (one conversation, or everywhere
    /// with `conversation: None` for scoped capabilities).
    /// Bumps the revocation epoch; surviving grants are
    /// re-stamped, in-flight runs fail their next host call.
    ///
    /// # Errors
    /// If the plugin is not installed.
    pub fn revoke(
        &mut self,
        plugin_id: &str,
        capability: PluginCapability,
        conversation: Option<&str>,
        now_ms: u64,
    ) -> Result<()> {
        let plugin = self.plugin_mut(plugin_id)?;
        plugin.grants.retain(|grant| {
            !(grant.capability == capability
                && (conversation.is_none() || grant.conversation.as_deref() == conversation))
        });
        plugin.revocation_epoch = plugin.revocation_epoch.saturating_add(1);
        let epoch = plugin.revocation_epoch;
        for grant in &mut plugin.grants {
            grant.epoch = epoch;
        }
        let fingerprint = plugin.manifest.author_fingerprint_hex.clone();
        self.sync_control(plugin_id);
        self.record(
            now_ms,
            plugin_id,
            &fingerprint,
            AuditKind::Revoke,
            Some(capability),
            conversation,
        );
        Ok(())
    }

    fn plugin_mut(&mut self, plugin_id: &str) -> Result<&mut InstalledPlugin> {
        self.state
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))
    }

    fn sync_control(&mut self, plugin_id: &str) {
        let Some(plugin) = self.state.plugins.get(plugin_id) else {
            return;
        };
        let control = self
            .controls
            .entry(plugin_id.to_string())
            .or_insert_with(|| {
                Arc::new(PluginControl {
                    enabled: AtomicBool::new(false),
                    epoch: AtomicU64::new(0),
                })
            });
        control.enabled.store(plugin.enabled, Ordering::SeqCst);
        control
            .epoch
            .store(plugin.revocation_epoch, Ordering::SeqCst);
    }

    fn kv_key(&self, plugin: &InstalledPlugin, namespace: &str) -> Zeroizing<[u8; 32]> {
        let mut info = Vec::new();
        info.extend_from_slice(b"aether plugin kv v1\0");
        info.extend_from_slice(namespace.as_bytes());
        info.push(0);
        info.extend_from_slice(plugin.manifest.id.as_bytes());
        info.push(0);
        info.extend_from_slice(plugin.manifest.author_fingerprint_hex.as_bytes());
        derive_key(&*self.master_key, b"aether-plugin", &info)
    }

    pub(crate) fn kv_get(
        &self,
        plugin_id: &str,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Vec<u8>>> {
        let plugin = self
            .get(plugin_id)
            .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))?;
        let map = if namespace == "prefs" {
            &plugin.prefs
        } else {
            &plugin.storage
        };
        let Some(ciphertext_hex) = map.get(key) else {
            return Ok(None);
        };
        let key_material = self.kv_key(plugin, namespace);
        let aad = kv_aad(plugin_id, namespace, key);
        decrypt(&key_material, &hex_decode(ciphertext_hex)?, &aad)
            .map(Some)
            .map_err(|_| PluginError::Host("plugin kv decrypt failed".into()))
    }

    pub(crate) fn kv_set(
        &mut self,
        plugin_id: &str,
        namespace: &str,
        key: &str,
        value: &[u8],
    ) -> Result<()> {
        if key.is_empty() || key.len() > MAX_KV_KEY_BYTES || key.chars().any(char::is_control) {
            return Err(PluginError::Limit("kv key refused".into()));
        }
        if value.len() > MAX_KV_VALUE_BYTES {
            return Err(PluginError::Limit("kv value over the cap".into()));
        }
        let quota = if namespace == "prefs" {
            MAX_PREFS_BYTES
        } else {
            MAX_STORAGE_BYTES
        };
        // Plaintext accounting: decrypt-free upper bound via
        // ciphertext size would overcount; track by summing
        // decoded lengths of existing values is also wrong
        // (nonce+tag). Sum (ciphertext - overhead) instead.
        let key_material = {
            let plugin = self
                .state
                .plugins
                .get(plugin_id)
                .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))?;
            self.kv_key(plugin, namespace)
        };
        let plugin = self.plugin_mut(plugin_id)?;
        let map = if namespace == "prefs" {
            &plugin.prefs
        } else {
            &plugin.storage
        };
        let mut used = 0usize;
        for (existing_key, ciphertext_hex) in map {
            if existing_key != key {
                used += (ciphertext_hex.len() / 2).saturating_sub(28);
            }
        }
        if used + value.len() > quota {
            return Err(PluginError::Limit("plugin kv quota exceeded".into()));
        }
        let aad = kv_aad(plugin_id, namespace, key);
        let ciphertext = encrypt(&key_material, value, &aad)
            .map_err(|_| PluginError::Host("plugin kv encrypt failed".into()))?;
        let plugin = self.plugin_mut(plugin_id)?;
        let map = if namespace == "prefs" {
            &mut plugin.prefs
        } else {
            &mut plugin.storage
        };
        map.insert(key.to_string(), hex_encode(&ciphertext));
        Ok(())
    }

    pub(crate) fn kv_delete(&mut self, plugin_id: &str, namespace: &str, key: &str) -> Result<()> {
        let plugin = self.plugin_mut(plugin_id)?;
        if namespace == "prefs" {
            plugin.prefs.remove(key);
        } else {
            plugin.storage.remove(key);
        }
        Ok(())
    }
}

fn kv_aad(plugin_id: &str, namespace: &str, key: &str) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"aether plugin kv v1\0");
    aad.extend_from_slice(plugin_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(namespace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key.as_bytes());
    aad
}

/// Numeric dotted-version key for downgrade refusal.
/// Non-numeric components count as 0; ordering only.
fn version_key(version: &str) -> Vec<u64> {
    version
        .split(['.', '-', '+'])
        .map(|part| {
            part.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u64>()
                .unwrap_or(0)
        })
        .collect()
}
