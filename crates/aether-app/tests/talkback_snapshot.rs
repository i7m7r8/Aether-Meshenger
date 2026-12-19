//! TalkBack bridge snapshot contract, proven on host against the
//! real `AppWindow`: collecting the accessible tree must yield
//! labelled, bounded nodes (the same snapshot the Android Java
//! virtual hierarchy serves to TalkBack), with no password value
//! ever present. The Android half (Java provider, JNI actions)
//! is device-proof only; see `docs/audit/talkback-bridge.md`.

use aether::AppWindow;
use aether::talkback_bridge_app::{
    ACTION_EXPAND, ACTION_LONG_PRESS, collect_snapshot, snapshot_json,
};
use slint::ComponentHandle;

#[test]
fn snapshot_contains_labelled_bounded_nodes() {
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            ..Default::default()
        },
    )))
    .expect("testing backend installs");
    let app = AppWindow::new().expect("AppWindow creates");
    app.window().set_size(slint::PhysicalSize::new(360, 800));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));

    let snapshot = collect_snapshot(&app);
    assert!(
        snapshot.nodes.len() > 10,
        "expected a real accessible tree, got {} nodes",
        snapshot.nodes.len()
    );
    assert_eq!(snapshot.nodes.len(), snapshot.handles.len());
    assert_eq!(snapshot.nodes.len(), snapshot.scroll_handles.len());
    // Nodes inside a Flickable/ListView (folder tabs, chat
    // list) are scrollable and carry a container handle, so
    // TalkBack two-finger scroll has somewhere to go.
    assert!(
        snapshot
            .nodes
            .iter()
            .zip(&snapshot.scroll_handles)
            .any(|(node, container)| node.scrollable && container.is_some()),
        "a scrollable node with a container handle: {:?}",
        snapshot
            .nodes
            .iter()
            .map(|node| (&node.label, node.scrollable))
            .collect::<Vec<_>>()
    );
    for node in &snapshot.nodes {
        assert!(!node.label.is_empty() || !node.value.is_empty());
        assert!(
            node.r > node.l && node.b > node.t,
            "node has area: {node:?}"
        );
        assert!(node.l >= 0 && node.t >= 0, "node on window: {node:?}");
        if node.password {
            assert!(node.value.is_empty(), "password value leaked: {node:?}");
        }
        // Long-press custom action contract: the bit and its
        // localised label always travel together, and the
        // expand bit (the internal dispatch) is never also
        // offered. Chat/message rows only exist with content,
        // so presence is asserted by the unit tests and the
        // device checklist, not here.
        assert_eq!(
            node.actions & ACTION_LONG_PRESS != 0,
            !node.long_press_label.is_empty(),
            "long-press bit/label mismatch: {node:?}"
        );
        if node.actions & ACTION_LONG_PRESS != 0 {
            assert_eq!(
                node.actions & ACTION_EXPAND,
                0,
                "duplicate expand: {node:?}"
            );
        }
    }
    // Bottom navigation tabs are activatable stops with labels.
    assert!(
        snapshot
            .nodes
            .iter()
            .any(|node| node.click && node.label.to_lowercase().contains("chat")),
        "chats tab present and activatable: {:?}",
        snapshot
            .nodes
            .iter()
            .map(|node| &node.label)
            .collect::<Vec<_>>()
    );
    // The JSON wire format parses and carries every node.
    let json = snapshot_json(&snapshot.nodes, &[]);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("snapshot JSON parses");
    assert_eq!(parsed.as_array().map(Vec::len), Some(snapshot.nodes.len()));
}
