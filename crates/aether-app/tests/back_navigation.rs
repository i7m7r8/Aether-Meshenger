//! Regression test: system Back (Android nav bar / gesture,
//! delivered by Slint's Android backend as `Key.Back`) must
//! navigate inside the app instead of closing it: dialogs and
//! sheets close first, tabs/subpages step back to the chats
//! list, an open conversation returns to the list, and only
//! Back at the root shows the exit confirmation dialog.
//!
//! One test, one window (headless testing backend limit, as in
//! `modern_ui_geometry.rs`); every phase reuses the same window
//! and dispatches real key events through the window.

use std::cell::Cell;
use std::rc::Rc;

use aether::AppWindow;
use slint::{ComponentHandle, SharedString};

fn press_back(app: &AppWindow) {
    app.window()
        .dispatch_event(slint::platform::WindowEvent::KeyPressed {
            text: slint::platform::Key::Back.into(),
        });
    app.window()
        .dispatch_event(slint::platform::WindowEvent::KeyReleased {
            text: slint::platform::Key::Back.into(),
        });
}

#[test]
fn back_navigates_inside_app_and_root_asks_before_exit() {
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some(SharedString::from("software")),
        },
    )))
    .expect("platform already initialized");
    let app = AppWindow::new().unwrap();
    app.window().set_size(slint::PhysicalSize::new(360, 800));
    app.show().unwrap();

    let exits = Rc::new(Cell::new(0));
    let exits_cb = exits.clone();
    app.on_exit_app(move || exits_cb.set(exits_cb.get() + 1));

    // Tab -> chats list, no exit dialog.
    for page in ["calls", "contacts", "stories", "new-message"] {
        app.set_current_page(SharedString::from(page));
        press_back(&app);
        assert_eq!(app.get_current_page(), "chats", "back from {page}");
        assert!(!app.get_exit_confirm_visible(), "no dialog from {page}");
    }

    // Settings subpage -> settings index -> chats list.
    app.set_current_page(SharedString::from("settings"));
    app.set_settings_section(SharedString::from("privacy"));
    press_back(&app);
    assert_eq!(app.get_current_page(), "settings");
    assert_eq!(app.get_settings_section(), "");
    press_back(&app);
    assert_eq!(app.get_current_page(), "chats");
    assert!(!app.get_exit_confirm_visible());

    // Group create step 1 -> step 0 -> chats list.
    app.set_current_page(SharedString::from("groups"));
    app.set_group_create_step(1);
    press_back(&app);
    assert_eq!(app.get_current_page(), "groups");
    assert_eq!(app.get_group_create_step(), 0);
    press_back(&app);
    assert_eq!(app.get_current_page(), "chats");

    // Open conversation -> chats list (no dialog).
    app.set_current_chat(SharedString::from("Alice"));
    press_back(&app);
    assert_eq!(app.get_current_chat(), "");
    assert_eq!(app.get_current_page(), "chats");
    assert!(!app.get_exit_confirm_visible());

    // Overlay sheet closes before any page navigation.
    app.set_current_page(SharedString::from("contacts"));
    app.set_profile_visible(true);
    press_back(&app);
    assert!(!app.get_profile_visible());
    assert_eq!(app.get_current_page(), "contacts");
    press_back(&app);
    assert_eq!(app.get_current_page(), "chats");

    // Live call: Back is consumed, never hangs up / navigates.
    app.set_current_page(SharedString::from("call"));
    app.set_call_state_code(SharedString::from("connected"));
    press_back(&app);
    assert_eq!(app.get_current_page(), "call");
    assert!(!app.get_exit_confirm_visible());
    // Terminal call: Back returns to the chats list.
    app.set_call_state_code(SharedString::from("ended"));
    app.set_call_state(SharedString::from("Ended"));
    press_back(&app);
    assert_eq!(app.get_current_page(), "chats");

    // Root: Back shows the exit confirmation, does not exit.
    press_back(&app);
    assert!(app.get_exit_confirm_visible());
    assert_eq!(exits.get(), 0);
    // Back again cancels the dialog and stays in the app.
    press_back(&app);
    assert!(!app.get_exit_confirm_visible());
    assert_eq!(app.get_current_page(), "chats");
    assert_eq!(exits.get(), 0);

    // The dialog paints (scrim + card over the chats list).
    app.set_exit_confirm_visible(true);
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let dark = buf
        .as_slice()
        .iter()
        .filter(|p| p.r < 90 && p.g < 90 && p.b < 90)
        .count();
    assert!(dark > 5_000, "exit dialog scrim should paint, got {dark}");
    app.set_exit_confirm_visible(false);
}
