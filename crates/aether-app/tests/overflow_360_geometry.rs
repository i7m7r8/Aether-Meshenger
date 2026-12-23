//! Regression test (Extra9): every screen's key controls must
//! lie inside a 360px phone viewport — no horizontal overflow.
//!
//! Static audit found four real overflows at 360px that pixel
//! counts never caught (the clipped control simply did not
//! paint): the connected direct-call control row (8 x 64px
//! cells = 512px, end-call pushed off-screen), the whiteboard
//! colour + line-width row (444px), the emoji skin-tone row
//! (~370px in 328px of sheet content) and the gallery tab row
//! (labels + counts + 20px spacing). The chat header also
//! squeezed the title to ~56px. Each phase below drives the
//! real window into that state and asserts the exact bounds of
//! the labelled controls through the accessible tree, in EN
//! and BN where the labels differ.

use aether::AppWindow;
use i_slint_backend_testing::ElementRoot;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

fn labelled_bounds(app: &AppWindow, label: &str) -> Option<(f32, f32, f32, f32)> {
    let mut found = None;
    app.root_element().visit_descendants::<()>(|element| {
        if found.is_none()
            && element
                .accessible_label()
                .is_some_and(|text| text.trim() == label)
        {
            let position = element.absolute_position();
            let size = element.size();
            found = Some((position.x, position.y, size.width, size.height));
        }
        std::ops::ControlFlow::Continue(())
    });
    found
}

fn assert_inside(app: &AppWindow, label: &str) {
    let (x, _y, width, _height) =
        labelled_bounds(app, label).unwrap_or_else(|| panic!("no element labelled {label:?}"));
    assert!(
        x >= -0.5 && x + width <= 360.5,
        "{label:?} must lie inside 360px: x={x} width={width}"
    );
}

fn tick(ms: u64) {
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(ms));
}

#[test]
fn key_controls_fit_360px_on_every_screen() {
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
    app.set_language(SharedString::from("en"));
    app.set_is_android(true);

    // Chat header with a long name: back / audio / video / more
    // all inside; search lives in the overflow menu at 360px.
    app.set_current_page(SharedString::from("chats"));
    app.set_current_chat(SharedString::from("Alice Longname Test Person"));
    app.set_current_chat_kind(SharedString::from("direct"));
    tick(300);
    for label in ["Back", "Audio call", "Video call", "More"] {
        assert_inside(&app, label);
    }

    // Connected direct video call on Android: all eight
    // controls (primary row + secondary row) inside 360px,
    // end-call included.
    app.set_current_page(SharedString::from("call"));
    app.set_call_peer(SharedString::from("Alice"));
    app.set_call_is_video(true);
    app.set_call_state_code(SharedString::from("connected"));
    app.set_call_state(SharedString::from("Connected"));
    tick(300);
    for label in [
        "Camera off",
        "Mute",
        "Hold",
        "Step away",
        "Share screen",
        "Earpiece",
        "Add people",
        "End call",
    ] {
        assert_inside(&app, label);
    }

    // Gallery tabs with counts.
    app.set_current_page(SharedString::from("chats"));
    app.set_call_state_code(SharedString::from("idle"));
    app.set_gallery_visible(true);
    tick(300);
    for label in ["Media", "Links", "Docs", "Audio"] {
        assert_inside(&app, label);
    }
    app.set_gallery_visible(false);
    tick(100);

    // Whiteboard: all six colours and all three pen widths.
    app.set_canvas_visible(true);
    tick(300);
    for index in 1..=6 {
        assert_inside(&app, &format!("Choose colour {index}"));
    }
    for index in 1..=3 {
        assert_inside(&app, &format!("Pen width {index}"));
    }
    app.set_canvas_visible(false);
    tick(100);

    // Reaction strip with an oversized custom set (8 emoji +
    // the "+" cell): cells are full 48px touch targets, never
    // shrunk to fit — a set wider than the sheet scrolls
    // sideways at a 50px pitch (48px cell + 2px spacing), so
    // the first cell lies inside 360px and the last sits at
    // x=350 in the scrollable content, still 48px wide.
    app.set_active_reaction_emoji(ModelRc::new(VecModel::from(
        ["❤", "👍", "😂", "😮", "😢", "🙏", "🔥", "🎉"]
            .iter()
            .map(|emoji| SharedString::from(*emoji))
            .collect::<Vec<_>>(),
    )));
    app.set_more_actions_for(SharedString::from("msg-1"));
    tick(500);
    assert_inside(&app, "React ❤");
    let (x, _y, width, _height) =
        labelled_bounds(&app, "React 🎉").expect("last reaction cell exists");
    assert!(
        (x - 350.0).abs() < 1.0 && (width - 48.0).abs() < 0.5,
        "oversized reaction set should scroll at 50px pitch with 48px cells: x={x} width={width}"
    );
    app.set_more_actions_for(SharedString::from(""));
    tick(400);

    // BN: gallery tabs and call controls with Bengali labels.
    app.set_language(SharedString::from("bn"));
    app.set_gallery_visible(true);
    tick(300);
    for label in ["মিডিয়া", "লিংক", "ডকস", "অডিও"] {
        assert_inside(&app, label);
    }
    app.set_gallery_visible(false);
    app.set_current_page(SharedString::from("call"));
    app.set_call_state_code(SharedString::from("connected"));
    tick(300);
    for label in ["কল শেষ করুন", "লোক যোগ করুন", "হোল্ড করুন"]
    {
        assert_inside(&app, label);
    }
}
