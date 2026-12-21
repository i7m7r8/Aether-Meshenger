//! slice14: Settings -> Plugins + message-path execution
//! over `aether-plugin`.
//!
//! Registry state (signed packages, grants, encrypted
//! per-plugin KV, audit log) lives in the encrypted store
//! under `plugin_registry_v1`; a picked-but-unconfirmed
//! package waits under `plugin_pending_package_hex` so the
//! preview -> confirm flow survives a restart and the
//! package is re-verified at confirm time. Installs land
//! DISABLED with no grants; enabling and per-conversation
//! granting are separate explicit taps.
//!
//! Execution is wired, not management-only:
//! - Compose: the composer's plugin button runs every
//!   enabled, ComposeTransform-granted plugin over the
//!   draft (user-invoked, sequential) and replaces it.
//! - Observe: a newly arrived incoming text message is
//!   delivered (deduped per plugin+message) to enabled
//!   plugins granted ChatObserve for that conversation, on
//!   a worker thread.
//! - Display: message rows in a conversation with a
//!   DisplayTransform grant render through the plugin
//!   (cached per plugin+message+body; stored text is
//!   never rewritten).
//! - Sends/edits a plugin requests go through the normal
//!   messaging path (`send_text_to_conversation` /
//!   `send_message_edit`) and the resulting message id is
//!   recorded with its attribution, shown in the bubble.
//! The registry is persisted after every run (audit, KV,
//! trap-disable). A corrupt registry blob fails closed:
//! the error is surfaced and the blob is never overwritten
//! by an empty default. Media-frame and UI-panel host
//! functions exist in the runtime but have no call/panel
//! surface yet, so granting those three capabilities is
//! refused with an honest EN/BN note (revoking a stale
//! grant still works) instead of a grant that does
//! nothing. The bounded runtime host functions exist and
//! are tested in `aether-plugin`; only the app surface
//! (call frames / panel rendering) is absent.

use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

use aether_crypto::aead::derive_key;
use aether_messaging::transfer_control::PluginCapability;
use aether_plugin::{
    EventKind, PluginAttribution, PluginEvent, PluginRegistry, PluginRegistryState, RunOutcome,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AppState, is_bn, latest_own_message, now_millis};

const REGISTRY_KEY: &str = "plugin_registry_v1";
const PENDING_KEY: &str = "plugin_pending_package_hex";
const ATTRIBUTION_KEY: &str = "plugin_attribution_v1";
const OBSERVED_KEY: &str = "plugin_observed_v1";
const MAX_OBSERVED_IDS: usize = 512;
const MAX_ATTRIBUTION_IDS: usize = 512;

fn t(bn: bool, en: &'static str, bn_text: &'static str) -> &'static str {
    if bn { bn_text } else { en }
}

fn master_key(state: &AppState) -> Zeroizing<[u8; 32]> {
    derive_key(
        &*state.store_key,
        b"aether-plugin-registry",
        b"plugin kv master v1",
    )
}

/// Load the registry, failing closed: a present-but-corrupt
/// blob is an error and is preserved untouched (never
/// silently replaced by an empty registry, which would
/// destroy installs/grants/KV on the next save).
fn load(state: &AppState, bn: bool) -> Result<PluginRegistry, String> {
    match state
        .store
        .get_app_state::<PluginRegistryState>(REGISTRY_KEY)
    {
        Ok(Some(stored)) => Ok(PluginRegistry::new(stored, master_key(state))),
        Ok(None) => Ok(PluginRegistry::new(
            PluginRegistryState::default(),
            master_key(state),
        )),
        Err(e) => Err(format!(
            "{}: {e}",
            t(
                bn,
                "Plugin data could not be read and was left untouched",
                "প্লাগইন ডেটা পড়া যায়নি এবং অপরিবর্তিত রাখা হয়েছে"
            )
        )),
    }
}

fn save(state: &AppState, registry: &PluginRegistry) -> Result<(), String> {
    state
        .store
        .put_app_state(REGISTRY_KEY, registry.state())
        .map_err(|e| e.to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

/// Stable capability name used in the grant form + list.
pub(crate) fn capability_name(capability: PluginCapability) -> &'static str {
    match capability {
        PluginCapability::ComposeTransform => "compose_transform",
        PluginCapability::ChatObserve => "chat_observe",
        PluginCapability::ChatSend => "chat_send",
        PluginCapability::DisplayTransform => "display_transform",
        PluginCapability::MediaAudio => "media_audio",
        PluginCapability::MediaVideo => "media_video",
        PluginCapability::Prefs => "prefs",
        PluginCapability::Storage => "storage",
        PluginCapability::UiPanel => "ui_panel",
    }
}

/// Capabilities with a real app surface today. Media-frame
/// and UI-panel host functions exist in the bounded
/// runtime, but no call/panel surface delivers events to
/// them yet, so the app must not offer grants for them.
fn app_surface_available(capability: PluginCapability) -> bool {
    !matches!(
        capability,
        PluginCapability::MediaAudio | PluginCapability::MediaVideo | PluginCapability::UiPanel
    )
}

fn parse_capability(text: &str) -> Option<PluginCapability> {
    [
        PluginCapability::ComposeTransform,
        PluginCapability::ChatObserve,
        PluginCapability::ChatSend,
        PluginCapability::DisplayTransform,
        PluginCapability::MediaAudio,
        PluginCapability::MediaVideo,
        PluginCapability::Prefs,
        PluginCapability::Storage,
        PluginCapability::UiPanel,
    ]
    .into_iter()
    .find(|capability| capability_name(*capability) == text.trim())
}

/// Attribution label shown in the bubble on plugin-sent/
/// edited content, so it never passes as the user's typing.
pub(crate) fn attribution_label(attribution: &PluginAttribution, bn: bool) -> String {
    if bn {
        format!(
            "প্লাগইন দিয়ে পাঠানো: {} ({})",
            attribution.plugin_name, attribution.plugin_id
        )
    } else {
        format!(
            "Sent by plugin: {} ({})",
            attribution.plugin_name, attribution.plugin_id
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredAttribution {
    plugin_id: String,
    plugin_name: String,
    author_fingerprint_hex: String,
}

/// message id -> attribution, for bubble labels.
pub(crate) fn attribution_labels(state: &AppState, bn: bool) -> BTreeMap<String, String> {
    let stored = state
        .store
        .get_app_state::<BTreeMap<String, StoredAttribution>>(ATTRIBUTION_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    stored
        .into_iter()
        .map(|(id, stored)| {
            let label = attribution_label(
                &PluginAttribution {
                    plugin_id: stored.plugin_id,
                    plugin_name: stored.plugin_name,
                    author_fingerprint_hex: stored.author_fingerprint_hex,
                },
                bn,
            );
            (id, label)
        })
        .collect()
}

fn record_attribution(state: &AppState, message_id: &str, attribution: &PluginAttribution) {
    let mut stored = state
        .store
        .get_app_state::<BTreeMap<String, StoredAttribution>>(ATTRIBUTION_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    stored.insert(
        message_id.to_string(),
        StoredAttribution {
            plugin_id: attribution.plugin_id.clone(),
            plugin_name: attribution.plugin_name.clone(),
            author_fingerprint_hex: attribution.author_fingerprint_hex.clone(),
        },
    );
    while stored.len() > MAX_ATTRIBUTION_IDS {
        let Some(first) = stored.keys().next().cloned() else {
            break;
        };
        stored.remove(&first);
    }
    if let Err(e) = state.store.put_app_state(ATTRIBUTION_KEY, &stored) {
        tracing::warn!("could not persist plugin attribution: {e}");
    }
}

/// Deliver a run's sends/edits through the normal messaging
/// path and record attribution on the resulting messages.
/// A send to a conversation the grant did not cover cannot
/// exist here (the runtime gate already refused it).
fn deliver_sends(state: &AppState, outcome: &RunOutcome) {
    for send in &outcome.sends {
        let Ok(conversation_id) = Uuid::parse_str(&send.conversation) else {
            tracing::warn!("plugin send to unparseable conversation refused");
            continue;
        };
        match &send.edit_message_id {
            Some(message_id) => {
                if let Err(e) =
                    crate::send_message_edit(state, conversation_id, message_id, &send.text)
                {
                    tracing::warn!("plugin edit not delivered: {e}");
                } else {
                    record_attribution(state, message_id, &send.attribution);
                }
            }
            None => {
                if let Err(e) = crate::send_text_to_conversation(state, conversation_id, &send.text)
                {
                    tracing::warn!("plugin send not delivered: {e}");
                } else if let Some(record) = latest_own_message(state, conversation_id, &send.text)
                {
                    record_attribution(state, &record.id, &send.attribution);
                }
            }
        }
    }
}

/// Enabled plugins effectively granted `capability` (for
/// `conversation` when scoped) right now.
fn granted_plugins(
    registry: &PluginRegistry,
    capability: PluginCapability,
    conversation: Option<&str>,
    now_ms: u64,
) -> Vec<String> {
    registry
        .installed()
        .iter()
        .filter(|plugin| {
            plugin
                .effective_grant_book(now_ms)
                .allows(&plugin.manifest, capability, conversation)
        })
        .map(|plugin| plugin.manifest.id.clone())
        .collect()
}

/// User-invoked compose transform: run each granted plugin
/// over the draft in id order; a failing/trapping plugin
/// leaves the text as it was before that plugin. Registry
/// (audit/KV/trap-disable) is persisted after the runs and
/// any plugin sends are delivered with attribution.
pub(crate) fn transform_draft(state: &AppState, draft: &str) -> String {
    let bn = is_bn(state);
    let mut registry = match load(state, bn) {
        Ok(registry) => registry,
        Err(e) => {
            tracing::warn!("plugin compose skipped: {e}");
            return draft.to_string();
        }
    };
    let now = now_millis();
    let plugins = granted_plugins(&registry, PluginCapability::ComposeTransform, None, now);
    let mut text = draft.to_string();
    for plugin_id in plugins {
        let event = PluginEvent {
            kind: EventKind::Compose,
            conversation: None,
            payload: text.clone().into_bytes(),
        };
        match registry.run_event(&plugin_id, &event, now) {
            Ok(outcome) => {
                deliver_sends(state, &outcome);
                if let Some(result) = outcome.compose_result
                    && !result.trim().is_empty()
                {
                    text = result;
                }
            }
            Err(e) => tracing::warn!("plugin {plugin_id} compose run refused: {e}"),
        }
    }
    if let Err(e) = save(state, &registry) {
        tracing::warn!("could not persist plugin registry after compose: {e}");
    }
    text
}

/// Display transform for one message row, cached per
/// plugin+message+body so refreshes do not re-run WASM.
/// Returns the (possibly transformed) display text; stored
/// messages are never rewritten.
pub(crate) fn display_text(
    state: &AppState,
    registry: &mut PluginRegistry,
    conversation_id: &str,
    message_id: &str,
    text: &str,
    now_ms: u64,
) -> String {
    let plugins = granted_plugins(
        registry,
        PluginCapability::DisplayTransform,
        Some(conversation_id),
        now_ms,
    );
    if plugins.is_empty() {
        return text.to_string();
    }
    static CACHE: OnceLock<Mutex<HashMap<(String, String, u64), String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut current = text.to_string();
    for plugin_id in plugins {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        current.hash(&mut hasher);
        let key = (plugin_id.clone(), message_id.to_string(), hasher.finish());
        if let Ok(guard) = cache.lock()
            && let Some(cached) = guard.get(&key)
        {
            current = cached.clone();
            continue;
        }
        let event = PluginEvent {
            kind: EventKind::Display,
            conversation: Some(conversation_id.to_string()),
            payload: current.clone().into_bytes(),
        };
        match registry.run_event(&plugin_id, &event, now_ms) {
            Ok(outcome) => {
                deliver_sends(state, &outcome);
                if let Some(result) = outcome.display_result
                    && !result.trim().is_empty()
                {
                    current = result;
                }
            }
            Err(e) => tracing::warn!("plugin {plugin_id} display run refused: {e}"),
        }
        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= 512 {
                guard.clear();
            }
            guard.insert(key, current.clone());
        }
    }
    current
}

/// Load a registry for a display pass; `None` (with the
/// error logged, blob preserved) when corrupt/absent work.
pub(crate) fn load_for_display(state: &AppState) -> Option<PluginRegistry> {
    match load(state, is_bn(state)) {
        Ok(registry) => Some(registry),
        Err(e) => {
            tracing::warn!("plugin display skipped: {e}");
            None
        }
    }
}

/// Persist after a display pass (audit/KV/trap-disable).
pub(crate) fn save_after_display(state: &AppState, registry: &PluginRegistry) {
    if let Err(e) = save(state, registry) {
        tracing::warn!("could not persist plugin registry after display: {e}");
    }
}

/// A message arrived in `conversation_id`: deliver the
/// newest incoming text copy to ChatObserve-granted
/// plugins on a worker thread, deduped per plugin+message
/// so refreshes/replays never re-observe. Plugin sends
/// from the run go through normal messaging + attribution.
pub(crate) fn observe_arrival(state: &Arc<AppState>, conversation_id: Uuid) {
    let state = state.clone();
    std::thread::spawn(move || {
        let bn = is_bn(&state);
        let mut registry = match load(&state, bn) {
            Ok(registry) => registry,
            Err(e) => {
                tracing::warn!("plugin observe skipped: {e}");
                return;
            }
        };
        let now = now_millis();
        let conversation = conversation_id.to_string();
        let plugins = granted_plugins(
            &registry,
            PluginCapability::ChatObserve,
            Some(&conversation),
            now,
        );
        if plugins.is_empty() {
            return;
        }
        let Ok((records, _)) = state
            .store
            .list_messages_for_before(&conversation, None, 20)
        else {
            return;
        };
        let Some(record) = records.iter().rev().find(|record| {
            record.sender_id != state.local_peer_id
                && matches!(record.kind.as_str(), "text" | "reply")
                && !record.body.is_empty()
        }) else {
            return;
        };
        let mut observed = state
            .store
            .get_app_state::<Vec<String>>(OBSERVED_KEY)
            .ok()
            .flatten()
            .unwrap_or_default();
        for plugin_id in plugins {
            let dedupe = format!("{plugin_id}:{}", record.id);
            if observed.contains(&dedupe) {
                continue;
            }
            observed.push(dedupe);
            let event = PluginEvent {
                kind: EventKind::Observe,
                conversation: Some(conversation.clone()),
                payload: record.body.clone().into_bytes(),
            };
            match registry.run_event(&plugin_id, &event, now) {
                Ok(outcome) => deliver_sends(&state, &outcome),
                Err(e) => tracing::warn!("plugin {plugin_id} observe run refused: {e}"),
            }
        }
        while observed.len() > MAX_OBSERVED_IDS {
            observed.remove(0);
        }
        if let Err(e) = state.store.put_app_state(OBSERVED_KEY, &observed) {
            tracing::warn!("could not persist plugin observe dedupe: {e}");
        }
        if let Err(e) = save(&state, &registry) {
            tracing::warn!("could not persist plugin registry after observe: {e}");
        }
    });
}

/// Format unix millis as `YYYY-MM-DD HH:MM UTC`, with
/// Bengali digits in BN mode (slice15 number policy:
/// user-facing dates use BN digits).
fn format_expiry(ms: u64, bn: bool) -> String {
    let secs = i64::try_from(ms / 1000).unwrap_or(i64::MAX);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let text = format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        day_secs / 3600,
        (day_secs % 3600) / 60
    );
    if bn {
        text.chars()
            .map(|c| match c {
                '0'..='9' => char::from_u32(u32::from(c) - u32::from('0') + 0x09E6).unwrap_or(c),
                _ => c,
            })
            .collect()
    } else {
        text
    }
}

/// Installed-plugin list for Settings, one block per plugin.
pub(crate) fn list_text(state: &AppState, bn: bool) -> String {
    let registry = match load(state, bn) {
        Ok(registry) => registry,
        Err(e) => return e,
    };
    if registry.installed().is_empty() {
        return t(
            bn,
            "No plugins installed. Plugins run only as sandboxed WebAssembly; there is no network or file access to grant.",
            "কোনো প্লাগইন ইনস্টল নেই। প্লাগইন শুধু স্যান্ডবক্সড WebAssembly হিসেবে চলে; নেটওয়ার্ক বা ফাইল অ্যাক্সেস দেওয়ার কোনো উপায় নেই।",
        )
        .to_string();
    }
    let mut lines = Vec::new();
    for plugin in registry.installed() {
        lines.push(format!(
            "{} ({}) v{} — {}",
            plugin.manifest.name,
            plugin.manifest.id,
            plugin.manifest.version,
            if plugin.enabled {
                t(bn, "enabled", "চালু")
            } else {
                t(bn, "disabled", "বন্ধ")
            }
        ));
        lines.push(format!(
            "{}: {}",
            t(bn, "Author fingerprint", "লেখকের ফিঙ্গারপ্রিন্ট"),
            plugin.manifest.author_fingerprint_hex
        ));
        let declared: Vec<&str> = plugin
            .manifest
            .capabilities
            .iter()
            .map(|capability| capability_name(*capability))
            .collect();
        lines.push(format!(
            "{}: {}",
            t(bn, "Declared", "ঘোষিত"),
            declared.join(", ")
        ));
        if plugin.grants.is_empty() {
            lines.push(t(bn, "Grants: none", "অনুমতি: নেই").to_string());
        } else {
            for grant in &plugin.grants {
                let scope = grant.conversation.as_deref().unwrap_or("-");
                let expiry = grant.expires_at_ms.map_or_else(
                    || t(bn, "until revoked", "বাতিল না করা পর্যন্ত").to_string(),
                    |expiry| {
                        format!(
                            "{} {}",
                            t(bn, "expires", "মেয়াদ শেষ"),
                            format_expiry(expiry, bn)
                        )
                    },
                );
                lines.push(format!(
                    "{}: {} @ {} ({})",
                    t(bn, "Grant", "অনুমতি"),
                    capability_name(grant.capability),
                    scope,
                    expiry
                ));
            }
        }
        if plugin
            .manifest
            .capabilities
            .iter()
            .any(|capability| !app_surface_available(*capability))
        {
            lines.push(
                t(
                    bn,
                    "Note: media/panel capabilities have no app surface yet and cannot be granted.",
                    "নোট: মিডিয়া/প্যানেল অনুমতির এখনো অ্যাপে ব্যবহার নেই, দেওয়া যাবে না।",
                )
                .to_string(),
            );
        }
        if plugin.exfiltration_warning() {
            lines.push(
                t(
                    bn,
                    "Warning: this plugin can both observe and send. Observed messages could be copied into a chat it may send to.",
                    "সতর্কতা: এই প্লাগইন দেখতেও পারে, পাঠাতেও পারে। দেখা বার্তা এমন চ্যাটে কপি হতে পারে যেখানে এটি পাঠাতে পারে।",
                )
                .to_string(),
            );
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

/// Verify picked package bytes and stash them as pending;
/// returns the preview text. Installs nothing.
pub(crate) fn stage_package(state: &AppState, bytes: &[u8], bn: bool) -> Result<String, String> {
    let registry = load(state, bn)?;
    let preview = registry
        .preview(bytes)
        .map_err(|e| format!("{}: {e}", t(bn, "Package refused", "প্যাকেজ প্রত্যাখ্যান")))?;
    state
        .store
        .put_app_state(PENDING_KEY, &hex_encode(bytes))
        .map_err(|e| e.to_string())?;
    let names = |caps: &std::collections::BTreeSet<PluginCapability>| {
        let list: Vec<&str> = caps.iter().map(|c| capability_name(*c)).collect();
        if list.is_empty() {
            "-".to_string()
        } else {
            list.join(", ")
        }
    };
    let mut lines = vec![
        format!(
            "{} {} ({}) v{}",
            t(bn, "Install", "ইনস্টল"),
            preview.manifest.name,
            preview.manifest.id,
            preview.manifest.version
        ),
        format!(
            "{}: {}",
            t(bn, "Author fingerprint", "লেখকের ফিঙ্গারপ্রিন্ট"),
            preview.author_fingerprint_hex
        ),
        format!(
            "{}: {}",
            t(bn, "New capabilities", "নতুন অনুমতি"),
            names(&preview.capability_diff.added)
        ),
        format!(
            "{}: {}",
            t(bn, "Removed capabilities", "বাদ যাওয়া অনুমতি"),
            names(&preview.capability_diff.removed)
        ),
    ];
    // Upgrade: show exactly which existing grants survive
    // (capability still declared) and which are pruned.
    if preview.is_upgrade
        && let Some(installed) = registry.get(&preview.manifest.id)
    {
        let (kept, pruned): (Vec<String>, Vec<String>) = installed.grants.iter().fold(
            (Vec::new(), Vec::new()),
            |(mut kept, mut pruned), grant| {
                let label = format!(
                    "{} @ {}",
                    capability_name(grant.capability),
                    grant.conversation.as_deref().unwrap_or("-")
                );
                if preview.manifest.capabilities.contains(&grant.capability) {
                    kept.push(label);
                } else {
                    pruned.push(label);
                }
                (kept, pruned)
            },
        );
        lines.push(format!(
            "{}: {}",
            t(bn, "Grants kept after upgrade", "আপগ্রেডের পর থাকবে"),
            if kept.is_empty() {
                "-".to_string()
            } else {
                kept.join(", ")
            }
        ));
        lines.push(format!(
            "{}: {}",
            t(bn, "Grants removed by upgrade", "আপগ্রেডে বাদ যাবে"),
            if pruned.is_empty() {
                "-".to_string()
            } else {
                pruned.join(", ")
            }
        ));
    }
    if preview.author_changed {
        lines.push(
            t(
                bn,
                "The author changed. This is a new plugin, not an upgrade: uninstall the old one first.",
                "লেখক বদলে গেছে। এটি আপগ্রেড নয়, নতুন প্লাগইন: আগে পুরনোটা আনইনস্টল করুন।",
            )
            .to_string(),
        );
    }
    if preview.exfiltration_warning {
        lines.push(
            t(
                bn,
                "Warning: this plugin asks to both observe and send messages. Anything it observes could be copied into a chat it may send to.",
                "সতর্কতা: এই প্লাগইন বার্তা দেখতে ও পাঠাতে দুটোই চায়। যা দেখবে, তা এমন চ্যাটে কপি হতে পারে যেখানে এটি পাঠাতে পারে।",
            )
            .to_string(),
        );
    }
    lines.push(
        t(
            bn,
            "Confirming installs it disabled, with no new grants. You enable it and grant each chat separately.",
            "নিশ্চিত করলে এটি বন্ধ অবস্থায়, নতুন অনুমতি ছাড়া ইনস্টল হবে। চালু করা ও প্রতিটি চ্যাটে অনুমতি দেওয়া আলাদা করে করতে হবে।",
        )
        .to_string(),
    );
    Ok(lines.join("\n"))
}

/// Confirm the pending install (re-verified inside
/// `install`; capability diff was shown in the preview).
pub(crate) fn confirm_install(state: &AppState, bn: bool) -> Result<String, String> {
    let pending = state
        .store
        .get_app_state::<String>(PENDING_KEY)
        .map_err(|e| e.to_string())?
        .filter(|pending| !pending.is_empty())
        .ok_or_else(|| {
            t(
                bn,
                "No package waiting to install.",
                "ইনস্টলের অপেক্ষায় কোনো প্যাকেজ নেই।",
            )
            .to_string()
        })?;
    let bytes = hex_decode(&pending)
        .ok_or_else(|| t(bn, "Pending package is damaged.", "অপেক্ষমাণ প্যাকেজ নষ্ট।").to_string())?;
    let mut registry = load(state, bn)?;
    registry
        .install(&bytes, true, now_millis())
        .map_err(|e| e.to_string())?;
    save(state, &registry)?;
    // Clearing the pending slot is part of the operation:
    // a failure is reported, never swallowed (the install
    // itself stands and is named as such).
    state
        .store
        .put_app_state(PENDING_KEY, &String::new())
        .map_err(|e| {
            format!(
                "{}: {e}",
                t(
                    bn,
                    "Installed disabled, but the pending package could not be cleared",
                    "বন্ধ অবস্থায় ইনস্টল হয়েছে, কিন্তু অপেক্ষমাণ প্যাকেজ মোছা যায়নি"
                )
            )
        })?;
    Ok(t(
        bn,
        "Installed disabled. Enable it below, then grant chats one by one.",
        "বন্ধ অবস্থায় ইনস্টল হয়েছে। নিচে চালু করুন, তারপর একে একে চ্যাটে অনুমতি দিন।",
    )
    .to_string())
}

/// Drop the pending package without installing.
pub(crate) fn cancel_install(state: &AppState, bn: bool) -> Result<String, String> {
    state
        .store
        .put_app_state(PENDING_KEY, &String::new())
        .map_err(|e| e.to_string())?;
    Ok(t(bn, "Install cancelled.", "ইনস্টল বাতিল হয়েছে।").to_string())
}

pub(crate) fn set_enabled(
    state: &AppState,
    plugin_id: &str,
    enabled: bool,
    bn: bool,
) -> Result<String, String> {
    let mut registry = load(state, bn)?;
    registry
        .set_enabled(plugin_id.trim(), enabled, now_millis())
        .map_err(|e| e.to_string())?;
    save(state, &registry)?;
    Ok(if enabled {
        t(
            bn,
            "Plugin enabled. Grants still apply per chat.",
            "প্লাগইন চালু হয়েছে। অনুমতি এখনো চ্যাট অনুযায়ী প্রযোজ্য।",
        )
    } else {
        t(bn, "Plugin disabled.", "প্লাগইন বন্ধ হয়েছে।")
    }
    .to_string())
}

/// Grant (with an expiry choice: `expiry_days` 0 = until
/// revoked, otherwise that many days from now) or revoke.
pub(crate) fn grant_or_revoke(
    state: &AppState,
    plugin_id: &str,
    capability_text: &str,
    conversation: &str,
    expiry_days_text: &str,
    grant: bool,
    bn: bool,
) -> Result<String, String> {
    let capability = parse_capability(capability_text).ok_or_else(|| {
        t(
            bn,
            "Unknown capability name. Use one of the declared names shown in the list.",
            "অজানা অনুমতির নাম। তালিকায় দেখানো ঘোষিত নামগুলোর একটি ব্যবহার করুন।",
        )
        .to_string()
    })?;
    if grant && !app_surface_available(capability) {
        return Err(t(
            bn,
            "This capability has no app surface yet (no call-frame or panel delivery), so it cannot be granted. Nothing was changed.",
            "এই অনুমতির এখনো অ্যাপে কোনো ব্যবহার নেই (কল-ফ্রেম বা প্যানেল পৌঁছায় না), তাই এটি দেওয়া যাবে না। কিছু বদলায়নি।",
        )
        .to_string());
    }
    let conversation = conversation.trim();
    let scoped = capability.is_conversation_scoped();
    if scoped && conversation.is_empty() {
        return Err(t(
            bn,
            "This capability is per chat: enter the conversation id.",
            "এই অনুমতি চ্যাট অনুযায়ী: কথোপকথনের আইডি দিন।",
        )
        .to_string());
    }
    let expiry_days: i32 = expiry_days_text.trim().parse().unwrap_or(-1);
    if grant && !(0..=3650).contains(&expiry_days) {
        return Err(t(
            bn,
            "Expiry must be 0 (until revoked) to 3650 days.",
            "মেয়াদ ০ (বাতিল না করা পর্যন্ত) থেকে ৩৬৫০ দিনের মধ্যে হতে হবে।",
        )
        .to_string());
    }
    let now = now_millis();
    let expires_at_ms = if grant && expiry_days > 0 {
        Some(now.saturating_add(u64::try_from(expiry_days).unwrap_or(0) * 86_400_000))
    } else {
        None
    };
    let mut registry = load(state, bn)?;
    if grant {
        registry
            .grant(
                plugin_id.trim(),
                capability,
                scoped.then_some(conversation),
                expires_at_ms,
                now,
            )
            .map_err(|e| e.to_string())?;
    } else {
        registry
            .revoke(
                plugin_id.trim(),
                capability,
                scoped.then_some(conversation),
                now,
            )
            .map_err(|e| e.to_string())?;
    }
    save(state, &registry)?;
    Ok(if grant {
        match expires_at_ms {
            Some(expiry) => format!(
                "{} {}",
                t(bn, "Granted until", "অনুমতি দেওয়া হয়েছে, মেয়াদ"),
                format_expiry(expiry, bn)
            ),
            None => t(
                bn,
                "Granted until revoked. You can revoke it here at any time.",
                "বাতিল না করা পর্যন্ত অনুমতি দেওয়া হয়েছে। এখান থেকে যেকোনো সময় বাতিল করতে পারবেন।",
            )
            .to_string(),
        }
    } else {
        t(bn, "Revoked.", "বাতিল হয়েছে।").to_string()
    })
}

pub(crate) fn uninstall(state: &AppState, plugin_id: &str, bn: bool) -> Result<String, String> {
    let mut registry = load(state, bn)?;
    registry
        .uninstall(plugin_id.trim(), now_millis())
        .map_err(|e| e.to_string())?;
    save(state, &registry)?;
    Ok(t(
        bn,
        "Plugin uninstalled; its package, grants and stored data are deleted.",
        "প্লাগইন আনইনস্টল হয়েছে; এর প্যাকেজ, অনুমতি ও সংরক্ষিত ডেটা মুছে গেছে।",
    )
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_names_round_trip() {
        for capability in [
            PluginCapability::ComposeTransform,
            PluginCapability::ChatObserve,
            PluginCapability::ChatSend,
            PluginCapability::DisplayTransform,
            PluginCapability::MediaAudio,
            PluginCapability::MediaVideo,
            PluginCapability::Prefs,
            PluginCapability::Storage,
            PluginCapability::UiPanel,
        ] {
            assert_eq!(
                parse_capability(capability_name(capability)),
                Some(capability)
            );
        }
        assert_eq!(parse_capability("network"), None);
        assert_eq!(parse_capability("filesystem"), None);
    }

    #[test]
    fn media_and_panel_grants_are_honestly_unavailable() {
        for capability in [
            PluginCapability::MediaAudio,
            PluginCapability::MediaVideo,
            PluginCapability::UiPanel,
        ] {
            assert!(!app_surface_available(capability), "{capability:?}");
        }
        for capability in [
            PluginCapability::ComposeTransform,
            PluginCapability::ChatObserve,
            PluginCapability::ChatSend,
            PluginCapability::DisplayTransform,
            PluginCapability::Prefs,
            PluginCapability::Storage,
        ] {
            assert!(app_surface_available(capability), "{capability:?}");
        }
    }

    #[test]
    fn expiry_format_en_and_bn() {
        // 2026-12-21 09:36:00 UTC.
        let ms = 1_797_845_760_000;
        assert_eq!(format_expiry(ms, false), "2026-12-21 09:36 UTC");
        assert_eq!(format_expiry(ms, true), "২০২৬-১২-২১ ০৯:৩৬ UTC");
        assert_eq!(format_expiry(0, false), "1970-01-01 00:00 UTC");
    }
}
