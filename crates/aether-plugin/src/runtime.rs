//! slice14: wasmi runtime. One fresh store/instance per
//! run (no state survives between runs except encrypted KV),
//! fuel + memory + table + host-call + output caps, host
//! functions defined only for granted capabilities and
//! re-gated on every call by plugin id + author fingerprint
//! identity, `PluginGrantBook::allows`, grant expiry and
//! the live revocation epoch. A trap disables the plugin;
//! the app keeps running.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aether_messaging::transfer_control::{PluginCapability, PluginGrantBook, PluginManifest};
use wasmi::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

use crate::package::{SignedPackage, verify_package};
use crate::registry::{
    AuditKind, InstalledPlugin, PluginAttribution, PluginControl, PluginRegistry,
};
use crate::{
    EVENT_PAYLOAD_OFFSET, MAX_EVENT_BYTES, MAX_HOST_CALLS_PER_RUN, MAX_KV_VALUE_BYTES,
    MAX_MEMORY_BYTES, MAX_OUTPUT_BYTES, MAX_SEND_TEXT_BYTES, MAX_SENDS_PER_RUN, MAX_TABLE_ELEMENTS,
    PluginError, RUN_FUEL, Result, hex_decode,
};

/// Host import module name guests link against.
pub const HOST_MODULE: &str = "aether";
/// Guest export the host calls: `(ptr: i32, len: i32) -> i32`.
pub const GUEST_ENTRY: &str = "on_event";
/// Guest memory export the host reads/writes.
pub const GUEST_MEMORY: &str = "memory";

/// Status codes returned to the guest by host functions.
pub mod status {
    /// Call succeeded.
    pub const OK: i32 = 0;
    /// Capability denied (undeclared/ungranted/expired/revoked).
    pub const DENIED: i32 = -1;
    /// A hard cap would be exceeded.
    pub const LIMIT: i32 = -2;
    /// Bad guest pointer/length or non-UTF-8 where required.
    pub const BAD_INPUT: i32 = -3;
    /// Key not found (KV get).
    pub const NOT_FOUND: i32 = -4;
}

/// What kind of event is being delivered. Each kind is
/// gated by its capability before load (observe/send/edit
/// share the same `allows()` gate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// A message copy for observation (`ChatObserve`, per conversation).
    Observe,
    /// Draft text to transform (`ComposeTransform`).
    Compose,
    /// Display text to transform (`DisplayTransform`, per conversation).
    Display,
    /// Declarative panel request (`UiPanel`).
    UiPanel,
    /// Call audio frame (`MediaAudio`).
    MediaAudio,
    /// Call video frame (`MediaVideo`).
    MediaVideo,
    /// User-invoked run; requires only enabled + grants for
    /// whatever host functions it calls.
    Invoke,
}

impl EventKind {
    fn capability(self) -> Option<PluginCapability> {
        match self {
            Self::Observe => Some(PluginCapability::ChatObserve),
            Self::Compose => Some(PluginCapability::ComposeTransform),
            Self::Display => Some(PluginCapability::DisplayTransform),
            Self::UiPanel => Some(PluginCapability::UiPanel),
            Self::MediaAudio => Some(PluginCapability::MediaAudio),
            Self::MediaVideo => Some(PluginCapability::MediaVideo),
            Self::Invoke => None,
        }
    }

    fn code(self) -> u32 {
        match self {
            Self::Observe => 1,
            Self::Compose => 2,
            Self::Display => 3,
            Self::UiPanel => 4,
            Self::MediaAudio => 5,
            Self::MediaVideo => 6,
            Self::Invoke => 7,
        }
    }
}

/// One event delivered to a plugin. The payload handed to
/// the guest is a JSON envelope
/// `{"kind":n,"conversation":..,"payload":..}` with the
/// payload as lossy UTF-8 for text kinds and hex for media
/// kinds; the exact shape is the guest SDK contract.
#[derive(Clone, Debug)]
pub struct PluginEvent {
    /// Event kind (capability gate).
    pub kind: EventKind,
    /// Conversation for conversation-scoped kinds.
    pub conversation: Option<String>,
    /// Payload bytes (bounded by [`MAX_EVENT_BYTES`]).
    pub payload: Vec<u8>,
}

/// A message the plugin asked to send or edit. The caller
/// delivers it through the normal messaging path and must
/// display `attribution`; nothing is sent by this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentMessage {
    /// Target conversation id (grant-checked).
    pub conversation: String,
    /// Message id for edits; `None` for a new message.
    pub edit_message_id: Option<String>,
    /// Message text.
    pub text: String,
    /// Who really authored this content.
    pub attribution: PluginAttribution,
}

/// Everything one successful run produced. On a trap the
/// run returns `Err(Trapped)`, the plugin is disabled and
/// none of this is delivered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunOutcome {
    /// Guest return code from `on_event` (0 = ok by convention).
    pub guest_status: i32,
    /// Sends/edits to deliver with attribution.
    pub sends: Vec<SentMessage>,
    /// Compose-transform result, if produced.
    pub compose_result: Option<String>,
    /// Display-transform result, if produced.
    pub display_result: Option<String>,
    /// UI panel document, if produced.
    pub ui_panel: Option<String>,
    /// Processed audio frames, if produced.
    pub audio_frames: Vec<Vec<u8>>,
    /// Processed video frames, if produced.
    pub video_frames: Vec<Vec<u8>>,
    /// Bounded guest log lines (never audit-logged).
    pub logs: Vec<String>,
    /// Fuel consumed by the run.
    pub fuel_used: u64,
}

#[derive(Clone, Debug)]
enum KvOp {
    Set {
        namespace: &'static str,
        key: String,
        value: Vec<u8>,
    },
    Delete {
        namespace: &'static str,
        key: String,
    },
}

#[derive(Clone, Debug)]
struct PendingAudit {
    kind: AuditKind,
    capability: Option<PluginCapability>,
    conversation: Option<String>,
}

struct HostState {
    // Identity bound at load; every host call re-checks it
    // against the manifest instead of trusting which host
    // function was invoked.
    plugin_id: String,
    author_fingerprint_hex: String,
    manifest: PluginManifest,
    book: PluginGrantBook,
    control: Arc<PluginControl>,
    epoch_at_load: u64,
    limits: StoreLimits,
    host_calls: u32,
    output_bytes: usize,
    sends: Vec<SentMessage>,
    compose_result: Option<String>,
    display_result: Option<String>,
    ui_panel: Option<String>,
    audio_frames: Vec<Vec<u8>>,
    video_frames: Vec<Vec<u8>>,
    logs: Vec<String>,
    prefs_snapshot: BTreeMap<String, Vec<u8>>,
    storage_snapshot: BTreeMap<String, Vec<u8>>,
    event_conversation: Option<String>,
    kv_ops: Vec<KvOp>,
    audits: Vec<PendingAudit>,
}

impl HostState {
    fn identity_ok(&self) -> bool {
        self.manifest.id == self.plugin_id
            && self
                .manifest
                .author_fingerprint_hex
                .eq_ignore_ascii_case(&self.author_fingerprint_hex)
    }

    /// The one gate every host call passes: identity, live
    /// enable and revocation epoch, and `allows()` (declared
    /// and granted and unexpired at load; expiry is
    /// re-evaluated per run and runs are fuel-bounded, so a
    /// grant cannot be ridden far past expiry inside one run).
    ///
    /// Count one host call at entry, before any guest
    /// pointer is read: bad-input calls count too, so the
    /// 256 cap cannot be bypassed with invalid pointers
    /// (fuel would still bound them, but the published cap
    /// must be exact). Returns false once over the cap.
    fn count_call(&mut self) -> bool {
        self.host_calls = self.host_calls.saturating_add(1);
        self.host_calls <= MAX_HOST_CALLS_PER_RUN
    }

    fn live_ok(&self) -> bool {
        self.identity_ok()
            && self.control.enabled.load(Ordering::SeqCst)
            && self.control.epoch.load(Ordering::SeqCst) == self.epoch_at_load
    }

    fn gate(&mut self, capability: PluginCapability, conversation: Option<&str>) -> i32 {
        if self.host_calls > MAX_HOST_CALLS_PER_RUN {
            return status::LIMIT;
        }
        let live = self.live_ok();
        if !live || !self.book.allows(&self.manifest, capability, conversation) {
            self.audits.push(PendingAudit {
                kind: AuditKind::HostDenied,
                capability: Some(capability),
                conversation: conversation.map(str::to_string),
            });
            return status::DENIED;
        }
        status::OK
    }

    fn charge_output(&mut self, bytes: usize) -> bool {
        self.output_bytes = self.output_bytes.saturating_add(bytes);
        self.output_bytes <= MAX_OUTPUT_BYTES
    }
}

fn read_guest(caller: &Caller<'_, HostState>, ptr: i32, len: i32, cap: usize) -> Option<Vec<u8>> {
    let ptr = usize::try_from(ptr).ok()?;
    let len = usize::try_from(len).ok()?;
    if len > cap {
        return None;
    }
    let memory = caller.get_export(GUEST_MEMORY)?.into_memory()?;
    let data = memory.data(caller);
    data.get(ptr..ptr.checked_add(len)?).map(<[u8]>::to_vec)
}

fn read_guest_text(
    caller: &Caller<'_, HostState>,
    ptr: i32,
    len: i32,
    cap: usize,
) -> Option<String> {
    String::from_utf8(read_guest(caller, ptr, len, cap)?).ok()
}

fn write_guest(caller: &mut Caller<'_, HostState>, ptr: i32, bytes: &[u8]) -> bool {
    let Ok(ptr) = usize::try_from(ptr) else {
        return false;
    };
    let Some(memory) = caller
        .get_export(GUEST_MEMORY)
        .and_then(wasmi::Extern::into_memory)
    else {
        return false;
    };
    let data = memory.data_mut(caller);
    match data.get_mut(ptr..ptr.saturating_add(bytes.len())) {
        Some(slice) if slice.len() == bytes.len() => {
            slice.copy_from_slice(bytes);
            true
        }
        _ => false,
    }
}

/// What a host function name resolves to: unknown (refuse
/// the module), the bounded log sink available to any
/// enabled plugin (output/rate capped, content never
/// persisted), or a function gated by one capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostFunctionCapability {
    /// Not a host function this build provides.
    Unknown,
    /// Known and needs no capability (the log sink).
    Ungated,
    /// Known and gated by this capability.
    Gated(PluginCapability),
}

/// Host functions and the capability each one needs.
pub(crate) fn host_function_capability(name: &str) -> HostFunctionCapability {
    use HostFunctionCapability::{Gated, Ungated, Unknown};
    match name {
        "log" => Ungated,
        "send_message" | "edit_message" => Gated(PluginCapability::ChatSend),
        "compose_result" => Gated(PluginCapability::ComposeTransform),
        "display_result" => Gated(PluginCapability::DisplayTransform),
        "ui_panel_result" => Gated(PluginCapability::UiPanel),
        "submit_audio_frame" => Gated(PluginCapability::MediaAudio),
        "submit_video_frame" => Gated(PluginCapability::MediaVideo),
        "prefs_get" | "prefs_set" | "prefs_delete" => Gated(PluginCapability::Prefs),
        "storage_get" | "storage_set" | "storage_delete" => Gated(PluginCapability::Storage),
        _ => Unknown,
    }
}

fn granted_anywhere(
    book: &PluginGrantBook,
    manifest: &PluginManifest,
    capability: PluginCapability,
) -> bool {
    if capability.is_conversation_scoped() {
        book.per_conversation
            .keys()
            .any(|conversation| book.allows(manifest, capability, Some(conversation)))
    } else {
        book.allows(manifest, capability, None)
    }
}

/// Everything a run needs after the pre-load checks pass:
/// the pinned plugin + package, its effective grant book,
/// live control and the KV snapshots it may read.
struct PreparedRun {
    plugin: InstalledPlugin,
    package: SignedPackage,
    fingerprint: String,
    book: PluginGrantBook,
    control: Arc<PluginControl>,
    prefs_snapshot: BTreeMap<String, Vec<u8>>,
    storage_snapshot: BTreeMap<String, Vec<u8>>,
}

impl PluginRegistry {
    /// Run one event in a fresh sandbox.
    ///
    /// Before load: the stored package is re-verified
    /// (signature, hashes, fingerprint pin, host-API range),
    /// the plugin must be enabled, and the event capability
    /// must be declared + granted + unexpired in the current
    /// revocation epoch. During the run every host call
    /// re-checks identity + `allows()` + live epoch. A trap
    /// (including out of fuel / memory growth refusal)
    /// disables the plugin, audit-logs the trap and returns
    /// [`PluginError::Trapped`]; staged KV writes and sends
    /// from a trapped run are discarded.
    ///
    /// # Errors
    /// Denied, limit, verification or trapped errors as above.
    pub fn run_event(
        &mut self,
        plugin_id: &str,
        event: &PluginEvent,
        now_ms: u64,
    ) -> Result<RunOutcome> {
        let prepared = self.prepare_run(plugin_id, event, now_ms)?;
        let (engine, module) = self.load_module(&prepared, plugin_id, now_ms)?;
        self.execute_prepared(prepared, &engine, &module, plugin_id, event, now_ms)
    }

    /// Pre-load checks: payload cap, enabled, stored-package
    /// re-verification against the install pin, event
    /// capability grant, live control and KV snapshots.
    fn prepare_run(
        &mut self,
        plugin_id: &str,
        event: &PluginEvent,
        now_ms: u64,
    ) -> Result<PreparedRun> {
        if event.payload.len() > MAX_EVENT_BYTES {
            return Err(PluginError::Limit("event payload over the cap".into()));
        }
        let plugin = self
            .get(plugin_id)
            .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))?
            .clone();
        let fingerprint = plugin.manifest.author_fingerprint_hex.clone();
        if !plugin.enabled {
            self.record(
                now_ms,
                plugin_id,
                &fingerprint,
                AuditKind::HostDenied,
                event.kind.capability(),
                event.conversation.as_deref(),
            );
            return Err(PluginError::Denied("plugin is disabled".into()));
        }
        // Load-time re-verification + author/package pinning.
        let package_bytes = hex_decode(&plugin.package_hex)?;
        let package = verify_package(&package_bytes)?;
        if package.package_blake3_hex() != plugin.package_blake3_hex
            || package.manifest() != &plugin.manifest
        {
            self.disable_after_trap(plugin_id, now_ms);
            return Err(PluginError::Verification(
                "stored package does not match the install pin".into(),
            ));
        }
        let book = plugin.effective_grant_book(now_ms);
        if let Some(capability) = event.kind.capability()
            && !book.allows(&plugin.manifest, capability, event.conversation.as_deref())
        {
            self.record(
                now_ms,
                plugin_id,
                &fingerprint,
                AuditKind::HostDenied,
                Some(capability),
                event.conversation.as_deref(),
            );
            return Err(PluginError::Denied(
                "event capability not granted for this conversation".into(),
            ));
        }
        let control = self
            .control(plugin_id)
            .ok_or_else(|| PluginError::Host("missing plugin control".into()))?;
        let prefs_snapshot = if granted_anywhere(&book, &plugin.manifest, PluginCapability::Prefs) {
            self.kv_snapshot(plugin_id, "prefs")?
        } else {
            BTreeMap::new()
        };
        let storage_snapshot =
            if granted_anywhere(&book, &plugin.manifest, PluginCapability::Storage) {
                self.kv_snapshot(plugin_id, "storage")?
            } else {
                BTreeMap::new()
            };
        Ok(PreparedRun {
            plugin,
            package,
            fingerprint,
            book,
            control,
            prefs_snapshot,
            storage_snapshot,
        })
    }

    /// Build the engine, compile the entry module and apply
    /// the import policy: only known `aether` host functions,
    /// and only for capabilities granted somewhere. An
    /// ungranted-but-known import is a denial (grant and
    /// retry), an unknown import disables the plugin.
    fn load_module(
        &mut self,
        prepared: &PreparedRun,
        plugin_id: &str,
        now_ms: u64,
    ) -> Result<(Engine, Module)> {
        let mut config = Config::default();
        config.consume_fuel(true);
        config.allow_start_fn(false);
        // memory64 feature is not compiled in (Cargo.toml), so
        // memory64 modules are rejected at validation.
        config.wasm_multi_memory(false);
        config.wasm_tail_call(false);
        config.set_max_recursion_depth(64);
        let engine = Engine::new(&config);
        let module = match Module::new(&engine, prepared.package.entry_module()) {
            Ok(module) => module,
            Err(e) => {
                self.disable_after_trap(plugin_id, now_ms);
                return Err(PluginError::Trapped(format!("module rejected: {e}")));
            }
        };
        for import in module.imports() {
            let known = if import.module() == HOST_MODULE {
                host_function_capability(import.name())
            } else {
                HostFunctionCapability::Unknown
            };
            match known {
                HostFunctionCapability::Unknown => {
                    self.disable_after_trap(plugin_id, now_ms);
                    return Err(PluginError::Trapped(format!(
                        "unknown import {}.{}",
                        import.module(),
                        import.name()
                    )));
                }
                HostFunctionCapability::Gated(capability)
                    if !granted_anywhere(&prepared.book, &prepared.plugin.manifest, capability) =>
                {
                    self.record(
                        now_ms,
                        plugin_id,
                        &prepared.fingerprint,
                        AuditKind::HostDenied,
                        Some(capability),
                        None,
                    );
                    return Err(PluginError::Denied(
                        "plugin imports a host function for an ungranted capability".into(),
                    ));
                }
                HostFunctionCapability::Ungated | HostFunctionCapability::Gated(_) => {}
            }
        }
        Ok((engine, module))
    }

    /// Instantiate in a fresh capped store, write the event
    /// envelope, call the guest entry and finish the run.
    fn execute_prepared(
        &mut self,
        prepared: PreparedRun,
        engine: &Engine,
        module: &Module,
        plugin_id: &str,
        event: &PluginEvent,
        now_ms: u64,
    ) -> Result<RunOutcome> {
        let PreparedRun {
            plugin,
            package: _package,
            fingerprint,
            book,
            control,
            prefs_snapshot,
            storage_snapshot,
        } = prepared;
        let state = HostState {
            plugin_id: plugin_id.to_string(),
            author_fingerprint_hex: fingerprint.clone(),
            manifest: plugin.manifest.clone(),
            book: book.clone(),
            control,
            epoch_at_load: plugin.revocation_epoch,
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_MEMORY_BYTES)
                .table_elements(MAX_TABLE_ELEMENTS)
                .instances(1)
                .memories(1)
                .tables(1)
                .trap_on_grow_failure(true)
                .build(),
            host_calls: 0,
            output_bytes: 0,
            sends: Vec::new(),
            compose_result: None,
            display_result: None,
            ui_panel: None,
            audio_frames: Vec::new(),
            video_frames: Vec::new(),
            logs: Vec::new(),
            prefs_snapshot,
            storage_snapshot,
            event_conversation: event.conversation.clone(),
            kv_ops: Vec::new(),
            audits: Vec::new(),
        };
        let mut store = Store::new(engine, state);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(RUN_FUEL)
            .map_err(|e| PluginError::Host(format!("fuel: {e}")))?;
        let mut linker = Linker::<HostState>::new(engine);
        define_host_functions(&mut linker, &book, &plugin.manifest)?;
        let instance = match linker.instantiate_and_start(&mut store, module) {
            Ok(instance) => instance,
            Err(e) => {
                let audits = std::mem::take(&mut store.data_mut().audits);
                self.flush_audits(now_ms, plugin_id, &fingerprint, audits);
                self.disable_after_trap(plugin_id, now_ms);
                return Err(PluginError::Trapped(format!("instantiation failed: {e}")));
            }
        };
        let Some(memory) = instance.get_memory(&store, GUEST_MEMORY) else {
            self.disable_after_trap(plugin_id, now_ms);
            return Err(PluginError::Trapped("guest exports no memory".into()));
        };
        let envelope = event_envelope(event);
        if envelope.len() > MAX_EVENT_BYTES + 4096 {
            return Err(PluginError::Limit("event envelope over the cap".into()));
        }
        let offset = usize::try_from(EVENT_PAYLOAD_OFFSET).unwrap_or(usize::MAX);
        {
            let data = memory.data_mut(&mut store);
            let Some(slice) = data.get_mut(offset..offset.saturating_add(envelope.len())) else {
                self.disable_after_trap(plugin_id, now_ms);
                return Err(PluginError::Trapped(
                    "guest memory too small for the event".into(),
                ));
            };
            slice.copy_from_slice(&envelope);
        }
        let entry = match instance.get_typed_func::<(i32, i32), i32>(&store, GUEST_ENTRY) {
            Ok(entry) => entry,
            Err(e) => {
                self.disable_after_trap(plugin_id, now_ms);
                return Err(PluginError::Trapped(format!("guest entry missing: {e}")));
            }
        };
        let ptr = i32::try_from(EVENT_PAYLOAD_OFFSET).unwrap_or(i32::MAX);
        let len = i32::try_from(envelope.len()).unwrap_or(i32::MAX);
        let call = entry.call(&mut store, (ptr, len));
        let fuel_used = RUN_FUEL.saturating_sub(store.get_fuel().unwrap_or(0));
        let mut state = store.into_data();
        let audits = std::mem::take(&mut state.audits);
        self.flush_audits(now_ms, plugin_id, &fingerprint, audits);
        self.finish_run(
            plugin_id,
            event,
            now_ms,
            &fingerprint,
            call,
            fuel_used,
            state,
        )
    }

    /// Turn the guest call result into the run outcome: a
    /// trap disables the plugin and discards staged sends/KV;
    /// success applies staged KV writes in order.
    fn finish_run(
        &mut self,
        plugin_id: &str,
        event: &PluginEvent,
        now_ms: u64,
        fingerprint: &str,
        call: std::result::Result<i32, wasmi::Error>,
        fuel_used: u64,
        state: HostState,
    ) -> Result<RunOutcome> {
        match call {
            Err(e) => {
                self.disable_after_trap(plugin_id, now_ms);
                Err(PluginError::Trapped(e.to_string()))
            }
            Ok(guest_status) => {
                if event.kind == EventKind::Observe {
                    self.record(
                        now_ms,
                        plugin_id,
                        fingerprint,
                        AuditKind::ObserveDelivered,
                        Some(PluginCapability::ChatObserve),
                        event.conversation.as_deref(),
                    );
                }
                for op in state.kv_ops {
                    match op {
                        KvOp::Set {
                            namespace,
                            key,
                            value,
                        } => {
                            self.kv_set(plugin_id, namespace, &key, &value)?;
                        }
                        KvOp::Delete { namespace, key } => {
                            self.kv_delete(plugin_id, namespace, &key)?;
                        }
                    }
                }
                Ok(RunOutcome {
                    guest_status,
                    sends: state.sends,
                    compose_result: state.compose_result,
                    display_result: state.display_result,
                    ui_panel: state.ui_panel,
                    audio_frames: state.audio_frames,
                    video_frames: state.video_frames,
                    logs: state.logs,
                    fuel_used,
                })
            }
        }
    }

    fn kv_snapshot(&self, plugin_id: &str, namespace: &str) -> Result<BTreeMap<String, Vec<u8>>> {
        let plugin = self
            .get(plugin_id)
            .ok_or_else(|| PluginError::NotInstalled(plugin_id.to_string()))?;
        let keys: Vec<String> = if namespace == "prefs" {
            plugin.prefs.keys().cloned().collect()
        } else {
            plugin.storage.keys().cloned().collect()
        };
        let mut out = BTreeMap::new();
        for key in keys {
            if let Some(value) = self.kv_get(plugin_id, namespace, &key)? {
                out.insert(key, value);
            }
        }
        Ok(out)
    }

    fn flush_audits(
        &mut self,
        now_ms: u64,
        plugin_id: &str,
        fingerprint: &str,
        audits: Vec<PendingAudit>,
    ) {
        for audit in audits {
            self.record(
                now_ms,
                plugin_id,
                fingerprint,
                audit.kind,
                audit.capability,
                audit.conversation.as_deref(),
            );
        }
    }

    fn disable_after_trap(&mut self, plugin_id: &str, now_ms: u64) {
        let fingerprint = self
            .get(plugin_id)
            .map_or_default(|plugin| plugin.manifest.author_fingerprint_hex.clone());
        // set_enabled(false) bumps the epoch and audit-logs
        // Disable; record the Trap first so the log reads
        // cause -> effect.
        self.record(now_ms, plugin_id, &fingerprint, AuditKind::Trap, None, None);
        let _ = self.set_enabled(plugin_id, false, now_ms);
    }
}

fn event_envelope(event: &PluginEvent) -> Vec<u8> {
    let payload = match event.kind {
        EventKind::MediaAudio | EventKind::MediaVideo => crate::hex_encode(&event.payload),
        _ => String::from_utf8_lossy(&event.payload).into_owned(),
    };
    serde_json::json!({
        "kind": event.kind.code(),
        "conversation": event.conversation,
        "payload": payload,
    })
    .to_string()
    .into_bytes()
}

fn define_host_functions(
    linker: &mut Linker<HostState>,
    book: &PluginGrantBook,
    manifest: &PluginManifest,
) -> Result<()> {
    define_log(linker)?;
    if granted_anywhere(book, manifest, PluginCapability::ChatSend) {
        define_chat_send(linker)?;
    }
    if granted_anywhere(book, manifest, PluginCapability::ComposeTransform) {
        define_text_result(
            linker,
            "compose_result",
            PluginCapability::ComposeTransform,
            |state, text| state.compose_result = Some(text),
        )?;
    }
    if granted_anywhere(book, manifest, PluginCapability::DisplayTransform) {
        define_text_result(
            linker,
            "display_result",
            PluginCapability::DisplayTransform,
            |state, text| state.display_result = Some(text),
        )?;
    }
    if granted_anywhere(book, manifest, PluginCapability::UiPanel) {
        define_text_result(
            linker,
            "ui_panel_result",
            PluginCapability::UiPanel,
            |state, text| state.ui_panel = Some(text),
        )?;
    }
    if granted_anywhere(book, manifest, PluginCapability::MediaAudio) {
        define_frame_result(
            linker,
            "submit_audio_frame",
            PluginCapability::MediaAudio,
            true,
        )?;
    }
    if granted_anywhere(book, manifest, PluginCapability::MediaVideo) {
        define_frame_result(
            linker,
            "submit_video_frame",
            PluginCapability::MediaVideo,
            false,
        )?;
    }
    if granted_anywhere(book, manifest, PluginCapability::Prefs) {
        define_kv(linker, "prefs", PluginCapability::Prefs)?;
    }
    if granted_anywhere(book, manifest, PluginCapability::Storage) {
        define_kv(linker, "storage", PluginCapability::Storage)?;
    }
    Ok(())
}

/// Bounded log sink: no capability, hard output/rate caps,
/// content kept only in the run outcome.
fn define_log(linker: &mut Linker<HostState>) -> Result<()> {
    linker
        .func_wrap(
            HOST_MODULE,
            "log",
            |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
                if !caller.data_mut().count_call() {
                    return status::LIMIT;
                }
                // No capability, but identity + live enable/epoch
                // still gate it like every other host call.
                if !caller.data().live_ok() {
                    return status::DENIED;
                }
                let Some(text) = read_guest_text(&caller, ptr, len, 4096) else {
                    return status::BAD_INPUT;
                };
                let state = caller.data_mut();
                if !state.charge_output(text.len()) {
                    return status::LIMIT;
                }
                state.logs.push(text);
                status::OK
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    Ok(())
}

fn define_chat_send(linker: &mut Linker<HostState>) -> Result<()> {
    linker
        .func_wrap(
            HOST_MODULE,
            "send_message",
            |mut caller: Caller<'_, HostState>,
             conv_ptr: i32,
             conv_len: i32,
             text_ptr: i32,
             text_len: i32|
             -> i32 {
                send_or_edit(&mut caller, conv_ptr, conv_len, None, text_ptr, text_len)
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    linker
        .func_wrap(
            HOST_MODULE,
            "edit_message",
            |mut caller: Caller<'_, HostState>,
             conv_ptr: i32,
             conv_len: i32,
             id_ptr: i32,
             id_len: i32,
             text_ptr: i32,
             text_len: i32|
             -> i32 {
                send_or_edit(
                    &mut caller,
                    conv_ptr,
                    conv_len,
                    Some((id_ptr, id_len)),
                    text_ptr,
                    text_len,
                )
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    Ok(())
}

fn define_text_result(
    linker: &mut Linker<HostState>,
    name: &str,
    capability: PluginCapability,
    store: fn(&mut HostState, String),
) -> Result<()> {
    linker
        .func_wrap(
            HOST_MODULE,
            name,
            move |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
                text_result(&mut caller, capability, ptr, len, store)
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    Ok(())
}

fn define_frame_result(
    linker: &mut Linker<HostState>,
    name: &str,
    capability: PluginCapability,
    audio: bool,
) -> Result<()> {
    linker
        .func_wrap(
            HOST_MODULE,
            name,
            move |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
                frame_result(&mut caller, capability, ptr, len, audio)
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    Ok(())
}

fn send_or_edit(
    caller: &mut Caller<'_, HostState>,
    conv_ptr: i32,
    conv_len: i32,
    id: Option<(i32, i32)>,
    text_ptr: i32,
    text_len: i32,
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(conversation) = read_guest_text(caller, conv_ptr, conv_len, 256) else {
        return status::BAD_INPUT;
    };
    let edit_message_id = match id {
        Some((ptr, len)) => match read_guest_text(caller, ptr, len, 256) {
            Some(id) if !id.is_empty() => Some(id),
            _ => return status::BAD_INPUT,
        },
        None => None,
    };
    let Some(text) = read_guest_text(caller, text_ptr, text_len, MAX_SEND_TEXT_BYTES) else {
        return status::BAD_INPUT;
    };
    if conversation.is_empty() || text.is_empty() {
        return status::BAD_INPUT;
    }
    let state = caller.data_mut();
    // Send and edit pass the exact same gate as observe.
    let gate = state.gate(PluginCapability::ChatSend, Some(&conversation));
    if gate != status::OK {
        return gate;
    }
    if state.sends.len() >= usize::try_from(MAX_SENDS_PER_RUN).unwrap_or(usize::MAX)
        || !state.charge_output(text.len())
    {
        return status::LIMIT;
    }
    state.audits.push(PendingAudit {
        kind: if edit_message_id.is_some() {
            AuditKind::Edit
        } else {
            AuditKind::Send
        },
        capability: Some(PluginCapability::ChatSend),
        conversation: Some(conversation.clone()),
    });
    state.sends.push(SentMessage {
        conversation,
        edit_message_id,
        text,
        attribution: PluginAttribution {
            plugin_id: state.plugin_id.clone(),
            plugin_name: state.manifest.name.clone(),
            author_fingerprint_hex: state.author_fingerprint_hex.clone(),
        },
    });
    status::OK
}

fn text_result(
    caller: &mut Caller<'_, HostState>,
    capability: PluginCapability,
    ptr: i32,
    len: i32,
    store: impl FnOnce(&mut HostState, String),
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(text) = read_guest_text(caller, ptr, len, MAX_OUTPUT_BYTES) else {
        return status::BAD_INPUT;
    };
    let state = caller.data_mut();
    // Conversation-scoped results (display) are gated
    // against the exact conversation this event was
    // delivered for, never any granted conversation.
    let conversation = if capability.is_conversation_scoped() {
        state.event_conversation.clone()
    } else {
        None
    };
    let gate = state.gate(capability, conversation.as_deref());
    if gate != status::OK {
        return gate;
    }
    if !state.charge_output(text.len()) {
        return status::LIMIT;
    }
    store(state, text);
    status::OK
}

fn frame_result(
    caller: &mut Caller<'_, HostState>,
    capability: PluginCapability,
    ptr: i32,
    len: i32,
    audio: bool,
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(frame) = read_guest(caller, ptr, len, MAX_OUTPUT_BYTES) else {
        return status::BAD_INPUT;
    };
    let state = caller.data_mut();
    let gate = state.gate(capability, None);
    if gate != status::OK {
        return gate;
    }
    if !state.charge_output(frame.len()) {
        return status::LIMIT;
    }
    if audio {
        state.audio_frames.push(frame);
    } else {
        state.video_frames.push(frame);
    }
    status::OK
}

fn define_kv(
    linker: &mut Linker<HostState>,
    namespace: &'static str,
    capability: PluginCapability,
) -> Result<()> {
    linker
        .func_wrap(
            HOST_MODULE,
            &format!("{namespace}_get"),
            move |mut caller: Caller<'_, HostState>,
                  key_ptr: i32,
                  key_len: i32,
                  out_ptr: i32,
                  out_cap: i32|
                  -> i32 {
                kv_get(
                    &mut caller,
                    namespace,
                    capability,
                    key_ptr,
                    key_len,
                    out_ptr,
                    out_cap,
                )
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    linker
        .func_wrap(
            HOST_MODULE,
            &format!("{namespace}_set"),
            move |mut caller: Caller<'_, HostState>,
                  key_ptr: i32,
                  key_len: i32,
                  value_ptr: i32,
                  value_len: i32|
                  -> i32 {
                kv_set(
                    &mut caller,
                    namespace,
                    capability,
                    key_ptr,
                    key_len,
                    value_ptr,
                    value_len,
                )
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    linker
        .func_wrap(
            HOST_MODULE,
            &format!("{namespace}_delete"),
            move |mut caller: Caller<'_, HostState>, key_ptr: i32, key_len: i32| -> i32 {
                kv_delete(&mut caller, namespace, capability, key_ptr, key_len)
            },
        )
        .map_err(|e| PluginError::Host(format!("host function define: {e}")))?;
    Ok(())
}

fn kv_get(
    caller: &mut Caller<'_, HostState>,
    namespace: &'static str,
    capability: PluginCapability,
    key_ptr: i32,
    key_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(key) = read_guest_text(caller, key_ptr, key_len, 128) else {
        return status::BAD_INPUT;
    };
    let value = {
        let state = caller.data_mut();
        let gate = state.gate(capability, None);
        if gate != status::OK {
            return gate;
        }
        let snapshot = if namespace == "prefs" {
            &state.prefs_snapshot
        } else {
            &state.storage_snapshot
        };
        snapshot.get(&key).cloned()
    };
    let Some(value) = value else {
        return status::NOT_FOUND;
    };
    let cap = usize::try_from(out_cap).unwrap_or(0);
    if value.len() > cap {
        return status::LIMIT;
    }
    if write_guest(caller, out_ptr, &value) {
        i32::try_from(value.len()).unwrap_or(status::LIMIT)
    } else {
        status::BAD_INPUT
    }
}

fn kv_set(
    caller: &mut Caller<'_, HostState>,
    namespace: &'static str,
    capability: PluginCapability,
    key_ptr: i32,
    key_len: i32,
    value_ptr: i32,
    value_len: i32,
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(key) = read_guest_text(caller, key_ptr, key_len, 128) else {
        return status::BAD_INPUT;
    };
    let Some(value) = read_guest(caller, value_ptr, value_len, MAX_KV_VALUE_BYTES) else {
        return status::BAD_INPUT;
    };
    let state = caller.data_mut();
    let gate = state.gate(capability, None);
    if gate != status::OK {
        return gate;
    }
    if key.is_empty() {
        return status::BAD_INPUT;
    }
    if namespace == "prefs" {
        state.prefs_snapshot.insert(key.clone(), value.clone());
    } else {
        state.storage_snapshot.insert(key.clone(), value.clone());
    }
    state.kv_ops.push(KvOp::Set {
        namespace,
        key,
        value,
    });
    status::OK
}

fn kv_delete(
    caller: &mut Caller<'_, HostState>,
    namespace: &'static str,
    capability: PluginCapability,
    key_ptr: i32,
    key_len: i32,
) -> i32 {
    if !caller.data_mut().count_call() {
        return status::LIMIT;
    }
    let Some(key) = read_guest_text(caller, key_ptr, key_len, 128) else {
        return status::BAD_INPUT;
    };
    let state = caller.data_mut();
    let gate = state.gate(capability, None);
    if gate != status::OK {
        return gate;
    }
    if namespace == "prefs" {
        state.prefs_snapshot.remove(&key);
    } else {
        state.storage_snapshot.remove(&key);
    }
    state.kv_ops.push(KvOp::Delete { namespace, key });
    status::OK
}
