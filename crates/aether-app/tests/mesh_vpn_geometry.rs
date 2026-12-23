//! Regression test: the Mesh VPN settings entry
//! (Settings -> Network) renders at a 360px phone viewport
//! in both languages and both button states.
//!
//! The mesh VPN core/service/consent existed with no UI
//! entry; this block is that entry. The status and peer
//! lines are long wrapping text — the class of value that
//! once blanked the whole Settings page — so they are set
//! to realistic worst-case EN/BN strings here and the page
//! must still paint. Pixel counts alone are weak evidence
//! (any other network-settings row paints too), so the
//! Start/Stop button is also located through the
//! accessible tree and its exact bounds asserted inside
//! the viewport at 360px and 320px, light and dark, at
//! font-scale 1.3, in EN and BN.

use aether::AppWindow;
use i_slint_backend_testing::{AccessibleRole, ElementRoot};
use slint::{ComponentHandle, SharedString};

/// Bounds (x, y, width, height) of the element carrying
/// `label` as its accessible label, via the same
/// `ElementHandle` tree the TalkBack bridge walks.
fn labelled_bounds(app: &AppWindow, label: &str) -> Option<(f32, f32, f32, f32)> {
    let mut found = None;
    app.root_element().visit_descendants::<()>(|element| {
        if found.is_none()
            && element.accessible_role() == Some(AccessibleRole::Button)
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

/// The Mesh VPN toggle must exist, be a real touch target,
/// and lie fully inside the viewport width (a widened
/// Flickable pushing it off-screen is the blank-page bug
/// class). Vertical position may be below the fold — the
/// network section scrolls — so only width/height/x bind.
fn assert_toggle_inside(app: &AppWindow, label: &str, viewport_width: f32) {
    let (x, _y, width, height) =
        labelled_bounds(app, label).unwrap_or_else(|| panic!("no element labelled {label:?}"));
    assert!(
        x >= 0.0 && x + width <= viewport_width + 0.5,
        "{label:?} must lie inside {viewport_width}px: x={x} width={width}"
    );
    assert!(
        width >= 120.0 && height >= 44.0,
        "{label:?} must be a real touch target: {width}x{height}"
    );
}

/// Pixels that are not the near-white light-theme page
/// background, overall and in the top content strip
/// (y 100..400, below the settings header).
fn snapshot_stats(app: &AppWindow) -> (usize, usize) {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut content = 0usize;
    let mut strip = 0usize;
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            let is_bg = p.r > 235 && p.g > 235 && p.b > 235;
            if !is_bg {
                content += 1;
                if (100..400).contains(&y) {
                    strip += 1;
                }
            }
        }
    }
    (content, strip)
}

fn show_network_settings(app: &AppWindow) {
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("settings"));
    app.set_settings_section(SharedString::from("network"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

#[test]
fn mesh_vpn_block_renders_at_360px_en_and_bn() {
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

    // EN, off, with a long status + peer list.
    app.set_language(SharedString::from("en"));
    app.set_mesh_vpn_running(false);
    app.set_mesh_vpn_status(SharedString::from(
        "Off. 3 accepted contact(s) can be routed. Both phones must start Mesh VPN. \
         1 accepted contact(s) skipped (no session yet or address collision).",
    ));
    app.set_mesh_vpn_peers(SharedString::from(
        "Alice — 100.64.1.2\nBob — 100.127.254.9\nA very long contact display name — 100.100.100.100",
    ));
    show_network_settings(&app);
    assert_toggle_inside(&app, "Start Mesh VPN", 360.0);
    let (content, strip) = snapshot_stats(&app);
    assert!(
        content > 5_000,
        "network settings with Mesh VPN block should render, got {content} content pixels"
    );
    assert!(
        strip > 1_000,
        "Mesh VPN block should paint in the top strip, got {strip} content pixels"
    );

    // EN, running: Stop button + honest counters + exit
    // limit + no-forward-secrecy limit (the exact shape
    // `mesh_vpn_app::status_text` produces).
    app.set_mesh_vpn_running(true);
    app.set_mesh_vpn_status(SharedString::from(
        "On. Your mesh address is 100.64.1.2; 3 peer route(s). Queued 1234 packet(s) for \
         sending (12 dropped), wrote 1200 received packet(s) to the mesh. Internet exit \
         forwarding is off — only peer mesh addresses are routed (7 exit packet(s) dropped). \
         Keys are session-static: recorded packets have no forward secrecy.",
    ));
    show_network_settings(&app);
    assert_toggle_inside(&app, "Stop Mesh VPN", 360.0);
    let (content, strip) = snapshot_stats(&app);
    assert!(
        content > 5_000 && strip > 1_000,
        "running Mesh VPN block should render, got content {content} strip {strip}"
    );

    // BN, awaiting consent: longest labels, still 360px.
    app.set_language(SharedString::from("bn"));
    app.set_mesh_vpn_status(SharedString::from(
        "Android VPN অনুমতির অপেক্ষায় — চালিয়ে যেতে সিস্টেম ডায়ালগে অনুমতি দিন, \
         অথবা বাতিল করতে বন্ধ করুন চাপুন।",
    ));
    show_network_settings(&app);
    assert_toggle_inside(&app, "মেশ VPN বন্ধ করুন", 360.0);
    let (content, strip) = snapshot_stats(&app);
    assert!(
        content > 5_000 && strip > 1_000,
        "BN Mesh VPN block should render at 360px, got content {content} strip {strip}"
    );

    // Narrow + dark + large font: 320px viewport, dark
    // theme (pixel stats assume light, so bounds are the
    // evidence here), font-scale 1.3, BN running state.
    app.window().set_size(slint::PhysicalSize::new(320, 800));
    app.set_theme_dark(true);
    app.set_font_scale(1.3);
    show_network_settings(&app);
    assert_toggle_inside(&app, "মেশ VPN বন্ধ করুন", 320.0);
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let distinct: std::collections::BTreeSet<(u8, u8, u8)> =
        buf.as_slice().iter().map(|p| (p.r, p.g, p.b)).collect();
    assert!(
        distinct.len() > 20,
        "dark 320px network settings should paint varied content, got {} colours",
        distinct.len()
    );
    app.set_theme_dark(false);
    app.set_font_scale(1.0);
    app.window().set_size(slint::PhysicalSize::new(360, 800));

    // Tall window: the whole network section paints,
    // Mesh VPN block included, nothing pushed off-page.
    app.window().set_size(slint::PhysicalSize::new(360, 4000));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (content, _) = snapshot_stats(&app);
    assert!(
        content > 20_000,
        "full network settings should paint in a tall window, got {content} content pixels"
    );
}
