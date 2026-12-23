//! Regression test (Modern UI — call refinements): the duration
//! text, the bottom-right `PiP` and the active-state tints on
//! Mute / Share must paint, without changing the semi-full-screen
//! layout, `PiP` swap, timer or controls verified by
//! `call_screen_geometry.rs`.
//!
//! One test, one window: the headless testing backend supports a
//! single window per test binary (a second `AppWindow::new()` in
//! the same process falls back to winit and fails headless), so
//! every phase below reuses the same window, exactly as
//! `call_screen_geometry.rs` does.
//!
//! Headless geometry pattern (testing backend + software
//! renderer, `take_snapshot()` pixel counts). The 2026-12-02 UI
//! rewrite (Jami layout + Signal look) removed the teal duration
//! pill and the "Tap to swap" hint: the duration is now bold
//! white text in the header, the `PiP` floats bottom-right above
//! the control bar, and an active toggle (muted / sharing) is a
//! solid white circle with a dark icon (Signal style, see
//! `CallButton` kind "active"), distinct from the idle
//! translucent-white circles and the red End call circle.

use aether::AppWindow;
use slint::{ComponentHandle, SharedString};

fn frame_image(seed: &str) -> slint::Image {
    let invite = format!("aether2:{seed}@192.168.0.101:40231#0123456789abcdef");
    aether::invite_qr_png(&invite)
        .map_or_default(|png| slint::Image::load_from_data(&png, Some("png")).unwrap_or_default())
}

fn set_connected_call(app: &AppWindow) {
    app.set_incoming_call(false);
    app.set_call_peer(SharedString::from("Alice"));
    app.set_call_peer_initial(SharedString::from("A"));
    app.set_call_state(SharedString::from("Connected"));
    app.set_call_is_video(true);
    app.set_call_remote_video_live(true);
    app.set_call_remote_video_image(frame_image("remote-frame"));
    app.set_call_local_preview_image(frame_image("local-preview"));
    app.set_call_duration(SharedString::from("03:12"));
    app.set_call_video_status(SharedString::from("Camera — 1080p · Peer video is live"));
}

fn show_call(app: &AppWindow) {
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("call"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

fn tick(ms: u64) {
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(ms));
}

fn is_bg(p: slint::Rgba8Pixel) -> bool {
    // The call screen is black, so the dark background predicate
    // still applies here even though the rest of the app is light.
    p.r <= 40 && p.g <= 60 && p.b <= 40
}

fn is_bright(p: slint::Rgba8Pixel) -> bool {
    p.r > 150 && p.g > 150 && p.b > 150
}

/// Count pixels matching `pred` in the band y0..y1.
fn count_in_band(
    app: &AppWindow,
    y0: usize,
    y1: usize,
    pred: fn(slint::Rgba8Pixel) -> bool,
) -> usize {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut n = 0usize;
    for y in y0..y1.min(h) {
        for x in 0..w {
            if pred(px[y * w + x]) {
                n += 1;
            }
        }
    }
    n
}

#[test]
fn call_refinements_paint_without_shrinking_the_call_screen() {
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
    set_connected_call(&app);
    show_call(&app);

    // Duration: bold white timer text beside the state in the
    // header band (y 16..148), with the peer name above it.
    let header_bright = count_in_band(&app, 16, 148, is_bright);
    assert!(
        header_bright > 200,
        "call duration + peer name should paint white in the header, got {header_bright} bright pixels"
    );
    // PiP: the local preview floats bottom-right above the
    // control bar (108x72 at 360px, x ~236..344, y ~520..592
    // with the 196px Signal control bar).
    // Its QR frame paints bright; the black stage around it
    // does not.
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let px = buf.as_slice();
    let mut pip_bright = 0usize;
    for y in 540..635 {
        for x in 230..360 {
            let p = px[y * 360 + x];
            if is_bright(p) {
                pip_bright += 1;
            }
        }
    }
    assert!(
        pip_bright > 500,
        "PiP image should paint bright bottom-right above the controls, got {pip_bright} bright pixels"
    );
    // Bottom strip: the control bar paints (no swap hint any
    // more — the PiP tap-to-swap still works, it just has no
    // hint line). The strip must not be empty.
    let strip = count_in_band(&app, 600, 800, |p| !is_bg(p));
    assert!(
        strip > 10_000,
        "call control bar should paint in the bottom strip, got {strip} painted pixels"
    );
    // The stage still fills and the controls still paint (the
    // refinements must not have shrunk the call screen).
    let whole = count_in_band(&app, 0, 800, |p| !is_bg(p));
    assert!(
        whole > 100_000,
        "refined call screen should still paint, got {whole} painted pixels"
    );

    // Active toggle: a solid white #FFFFFF circle (56px,
    // ~2,400px of disc) in the bottom control sheet strip
    // (y 680..800; the sheet is the bottom 128px on desktop,
    // and the strip stays below the volume pill and the
    // exposed video stage above it). Idle circles are
    // translucent white over the dark sheet and the status
    // text is #C9C9C9, so near-pure-white pixels there are
    // only the idle icons' strokes; assert the differential
    // so icon paint cannot mask a missing active disc.
    let active_white = |p: slint::Rgba8Pixel| p.r > 240 && p.g > 240 && p.b > 240;
    let unmuted = count_in_band(&app, 680, 800, active_white);
    assert!(
        unmuted < 1_000,
        "unmuted call should not paint an active disc, got {unmuted} white pixels"
    );
    app.set_call_muted(true);
    tick(200);
    let muted = count_in_band(&app, 680, 800, active_white);
    assert!(
        muted > unmuted + 1_000,
        "muted call should paint the white active Mute disc, got {muted} white pixels (unmuted {unmuted})"
    );
    app.set_call_muted(false);
    tick(200);

    // Sharing: the same white active disc on the Share circle.
    let idle = count_in_band(&app, 680, 800, active_white);
    assert!(
        idle < 1_000,
        "idle call should not paint an active disc, got {idle} white pixels"
    );
    app.set_call_sharing_screen(true);
    tick(200);
    let sharing = count_in_band(&app, 680, 800, active_white);
    assert!(
        sharing > idle + 1_000,
        "sharing call should paint the white active Share disc, got {sharing} white pixels (idle {idle})"
    );
}
