//! slice14: guest SDK contract. A plugin is a WASM module
//! exporting `memory` and `on_event(ptr, len) -> i32`,
//! importing only the `aether` host functions for the
//! capabilities its signed manifest declares. The host
//! writes a JSON event envelope
//! `{"kind":n,"conversation":..,"payload":..}` at
//! [`crate::EVENT_PAYLOAD_OFFSET`] and calls `on_event`.
//! Kinds: 1 observe, 2 compose, 3 display, 4 ui-panel,
//! 5 media-audio, 6 media-video, 7 invoke. Media payloads
//! are hex; text payloads are UTF-8.
//!
//! Host functions return 0 on success or a negative
//! [`crate::runtime::status`] code. There is no network,
//! filesystem, clock, randomness or key access to import:
//! a module importing anything else is refused at load.

use aether_messaging::transfer_control::PluginCapability;

/// Every host function and the capability it requires
/// (`None` = bounded log sink for any enabled plugin).
pub const HOST_FUNCTIONS: &[(&str, Option<PluginCapability>)] = &[
    ("log", None),
    ("send_message", Some(PluginCapability::ChatSend)),
    ("edit_message", Some(PluginCapability::ChatSend)),
    ("compose_result", Some(PluginCapability::ComposeTransform)),
    ("display_result", Some(PluginCapability::DisplayTransform)),
    ("ui_panel_result", Some(PluginCapability::UiPanel)),
    ("submit_audio_frame", Some(PluginCapability::MediaAudio)),
    ("submit_video_frame", Some(PluginCapability::MediaVideo)),
    ("prefs_get", Some(PluginCapability::Prefs)),
    ("prefs_set", Some(PluginCapability::Prefs)),
    ("prefs_delete", Some(PluginCapability::Prefs)),
    ("storage_get", Some(PluginCapability::Storage)),
    ("storage_set", Some(PluginCapability::Storage)),
    ("storage_delete", Some(PluginCapability::Storage)),
];

/// Minimal example manifest (author fingerprint is filled
/// in by `sign_package` from the signing key).
pub const EXAMPLE_MANIFEST_JSON: &str = r#"{
  "id": "org.example.shout",
  "name": "Shout",
  "version": "1.0.0",
  "host_api_min": 1,
  "host_api_max": 1,
  "capabilities": ["compose_transform", "prefs"],
  "author_fingerprint_hex": "0000000000000000000000000000000000000000000000000000000000000000"
}"#;

/// Minimal guest in Rust (`wasm32-unknown-unknown`, cdylib):
/// upper-cases ASCII in the compose payload in place and
/// returns it via `compose_result`. Build with
/// `cargo build --target wasm32-unknown-unknown --release`,
/// rename the `.wasm` to `plugin.wasm`, then sign with
/// `aether_plugin::sign_package`. This source is the SDK
/// example; it is not compiled into the app.
pub const EXAMPLE_GUEST_RUST: &str = r#"
#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[link(wasm_import_module = "aether")]
extern "C" {
    fn compose_result(ptr: i32, len: i32) -> i32;
    fn log(ptr: i32, len: i32) -> i32;
}

/// The host writes the JSON event envelope at `ptr`.
/// A real plugin parses it; this example transforms the
/// raw bytes to keep the SDK surface obvious.
#[no_mangle]
pub extern "C" fn on_event(ptr: i32, len: i32) -> i32 {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(ptr as *mut u8, len as usize)
    };
    for byte in bytes.iter_mut() {
        if byte.is_ascii_lowercase() {
            *byte = byte.to_ascii_uppercase();
        }
    }
    unsafe { compose_result(ptr, len) }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{HostFunctionCapability, host_function_capability};
    use aether_messaging::transfer_control::PluginManifest;

    #[test]
    fn sdk_table_matches_runtime_gate() {
        for (name, capability) in HOST_FUNCTIONS {
            let expected = match capability {
                Some(capability) => HostFunctionCapability::Gated(*capability),
                None => HostFunctionCapability::Ungated,
            };
            assert_eq!(host_function_capability(name), expected, "{name}");
        }
        assert_eq!(
            host_function_capability("open_socket"),
            HostFunctionCapability::Unknown
        );
        assert_eq!(
            host_function_capability("read_file"),
            HostFunctionCapability::Unknown
        );
    }

    #[test]
    fn example_manifest_is_valid() {
        let manifest: PluginManifest = serde_json::from_str(EXAMPLE_MANIFEST_JSON).unwrap();
        manifest.validate().unwrap();
        assert_eq!(manifest.host_api_min, crate::HOST_API_VERSION);
    }
}
