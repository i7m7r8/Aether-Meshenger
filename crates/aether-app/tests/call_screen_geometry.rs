//! Regression test: the call screen is semi-full-screen and
//! Jami-like at a 360px phone viewport.
//!
//! The user tested the run #206 video APK on two phones and
//! reported (a) no call-duration display and (b) a small video
//! area. The call screen was rebuilt so the remote video fills
//! the whole stage edge to edge, with the peer name / state /
//! live duration in a scrimmed header over the top, the local
//! preview as a small picture-in-picture floating bottom-right
//! above the control bar, and the controls in a scrimmed bar
//! overlaid at the bottom. Audio calls use the same stage (avatar
//! + header + bottom controls) with no video area.
//!
//! The 2026-12-02 UI rewrite (Jami layout + Signal look) kept
//! this structure: the duration is now bold white text beside
//! the state (no teal pill), the avatar ring is Signal blue
//! (#2C6BED), and the End call button is still red. The test
//! counts painted pixels the same way, with blue replacing teal.
//!
//! The test renders the window headlessly with Slint's testing
//! backend + software renderer and counts painted pixels, so it
//! needs no display and no `SLINT_EMIT_DEBUG_INFO`. A QR PNG
//! stands in for a decoded video frame (both are real images);
//! what is measured is geometry — how much of the screen the
//! video area covers and whether every control paints inside
//! the viewport — not the frame content.

use aether::AppWindow;
use slint::{ComponentHandle, SharedString};

/// Painted-pixel counts, whole window and in the bands that
/// matter. The call screen is black (`col-camera` #000000), so
/// anything brighter than near-black is real content; `bright`
/// is white (QR modules / white text), `blue` is the Signal-blue
/// avatar ring (#2C6BED), `red` is the End call button (#dc2626).
#[derive(Default, Debug)]
struct Counts {
    non_bg: usize,
    bright: usize,
    blue: usize,
    red: usize,
    /// Leftmost / rightmost painted x in the bottom control strip.
    min_x: usize,
    max_x: usize,
}

fn is_blue(p: slint::Rgba8Pixel) -> bool {
    // Signal blue #2C6BED (44, 107, 237). Excludes white text
    // (all channels high) and the black stage.
    p.b >= 180 && p.r < 120 && p.g >= 60 && p.g <= 170
}

fn snapshot_counts(app: &AppWindow, y0: usize, y1: usize) -> Counts {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut counts = Counts {
        min_x: usize::MAX,
        ..Default::default()
    };
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            let is_bg = p.r <= 40 && p.g <= 60 && p.b <= 40;
            if !is_bg {
                counts.non_bg += 1;
                if p.r > 150 && p.g > 150 && p.b > 150 {
                    counts.bright += 1;
                }
                if is_blue(p) {
                    counts.blue += 1;
                }
                if p.r > 150 && p.g < 100 && p.b < 100 {
                    counts.red += 1;
                }
            }
            if y >= y0 && y < y1 && !is_bg {
                counts.min_x = counts.min_x.min(x);
                counts.max_x = counts.max_x.max(x);
            }
        }
    }
    counts
}

fn show_call(app: &AppWindow) {
    // Leave and re-enter the page so the conditional call layout
    // is (re)instantiated with the current property values,
    // exactly as on the phone when the user opens a call.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("call"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

/// A real PNG image to stand in for a decoded video frame.
fn frame_image(seed: &str) -> slint::Image {
    let invite = format!("aether2:{seed}@192.168.0.101:40231#0123456789abcdef");
    aether::invite_qr_png(&invite)
        .map_or_default(|png| slint::Image::load_from_data(&png, Some("png")).unwrap_or_default())
}

fn set_connected_call(app: &AppWindow, video: bool, remote_live: bool) {
    app.set_incoming_call(false);
    app.set_call_peer(SharedString::from("Alice"));
    app.set_call_peer_initial(SharedString::from("A"));
    app.set_call_state(SharedString::from("Connected"));
    app.set_call_is_video(video);
    app.set_call_remote_video_live(remote_live);
    app.set_call_remote_video_image(frame_image("remote-frame"));
    app.set_call_local_preview_image(frame_image("local-preview"));
    app.set_call_duration(SharedString::from("03:12"));
    app.set_call_video_status(SharedString::from("Camera — 1080p · Peer video is live"));
}

/// The bottom control strip (narrow 360x800): the control
/// sheet is the bottom 128px on desktop (y 672..800); the
/// strip sampled here (y 680..800) holds the status line and
/// the single Signal-style control row, and stays below the
/// volume pill floating above the sheet (y 616..664), whose
/// speaker glyph would otherwise be the leftmost painted
/// pixel. The End call circle is red and sits in that row.
///
/// `span` states (video: camera / mute / share / end, plus
/// speaker on Android) spread evenly across the bar, so the
/// painted controls must reach near both edges. The desktop
/// audio state has add-video / mute / end (speaker is
/// Android-only, share is video-only): three circles spread
/// evenly are legitimately centred (painted x ≈ 54..305), so
/// that state asserts centring/symmetry instead of a fake
/// full span. On a phone the audio row is add-video / mute /
/// speaker / end and does span.
fn assert_controls_visible(counts: &Counts, span: bool) {
    assert!(
        counts.red > 500,
        "End call button should paint in the bottom strip, got {} red pixels",
        counts.red
    );
    if span {
        assert!(
            counts.min_x <= 80,
            "bottom controls should start near the left, leftmost painted x is {}",
            counts.min_x
        );
        assert!(
            counts.max_x >= 280,
            "bottom controls should reach near the right, rightmost painted x is {}",
            counts.max_x
        );
    } else {
        assert!(
            counts.min_x >= 40 && counts.min_x <= 120,
            "centred audio controls should start left of centre, leftmost painted x is {}",
            counts.min_x
        );
        assert!(
            counts.max_x >= 240 && counts.max_x <= 320,
            "centred audio controls should end right of centre, rightmost painted x is {}",
            counts.max_x
        );
        let mid = usize::midpoint(counts.min_x, counts.max_x);
        assert!(
            (160..=200).contains(&mid),
            "audio controls should be centred on the 360px screen, painted midpoint x is {mid}"
        );
    }
}

#[test]
#[expect(clippy::too_many_lines)]
// One flow through every call-screen state (live video, swapped,
// waiting, audio, wide): splitting it would scatter the shared
// headless setup and the per-state pixel budgets across helpers
// and hide which state each threshold guards.
fn call_screen_video_fills_narrow_phone_and_controls_visible() {
    // Headless backend with a REAL software renderer so
    // take_snapshot() paints for real.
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

    // Control: the Contacts page renders fine. If it does not
    // render here either, the harness (not the page) is broken.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let control = snapshot_counts(&app, 0, 800);
    assert!(
        control.non_bg > 5_000,
        "contacts control should render, got {} painted pixels",
        control.non_bg
    );

    // Video call, remote video live: the video band (between the
    // header overlay and the bottom control bar, y 130..630)
    // must be mostly painted video, not a small 200px box — the
    // old layout painted ~200px of video on this screen.
    set_connected_call(&app, true, true);
    show_call(&app);
    let full = snapshot_counts(&app, 680, 800);
    let band = {
        let buf = app.window().take_snapshot().expect("take_snapshot failed");
        let (w, h) = (buf.width() as usize, buf.height() as usize);
        let px = buf.as_slice();
        let mut bright = 0usize;
        let mut non_bg = 0usize;
        for y in 130..630.min(h) {
            for x in 0..w {
                let p = px[y * w + x];
                if p.r > 40 || p.g > 60 || p.b > 40 {
                    non_bg += 1;
                    if p.r > 150 && p.g > 150 && p.b > 150 {
                        bright += 1;
                    }
                }
            }
        }
        (bright, non_bg)
    };
    assert!(
        band.0 > 40_000,
        "live remote video should fill the call screen at 360x800, got {} bright pixels in the video band (old 200px box painted ~15,000); full={full:?} band={band:?}",
        band.0
    );
    assert!(
        band.1 > 80_000,
        "video band should be mostly painted, got {} non-background pixels (a black-and-white frame paints ~82,000: its black modules count as background)",
        band.1
    );
    assert!(
        full.non_bg > 100_000,
        "whole call screen should paint, got {} painted pixels",
        full.non_bg
    );
    // The duration ("03:12") is bold white text beside the
    // state in the header band (y 16..130), with the peer name
    // above it — all white, so count bright pixels there.
    let header_bright = {
        let buf = app.window().take_snapshot().expect("take_snapshot failed");
        let (w, h) = (buf.width() as usize, buf.height() as usize);
        let px = buf.as_slice();
        let mut bright = 0usize;
        for y in 16..130.min(h) {
            for x in 0..w {
                let p = px[y * w + x];
                if p.r > 150 && p.g > 150 && p.b > 150 {
                    bright += 1;
                }
            }
        }
        bright
    };
    assert!(
        header_bright > 200,
        "call duration + peer name should paint white in the header, got {header_bright} bright pixels"
    );
    assert_controls_visible(&full, true);

    // Swapped (PiP tapped): the local preview now fills the big
    // view and the controls still paint — the swap must not
    // blank the stage or push anything off-screen.
    app.set_call_video_swapped(true);
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let swapped = snapshot_counts(&app, 680, 800);
    assert!(
        swapped.non_bg > 100_000,
        "swapped call screen should still paint, got {} painted pixels",
        swapped.non_bg
    );
    assert_controls_visible(&swapped, true);
    app.set_call_video_swapped(false);

    // Video call, remote video NOT arrived yet: no fake frame.
    // The band shows only the avatar ring + "Waiting for peer
    // video…" text (a few thousand bright pixels at most), never
    // a full-screen bright box pretending to be video. The band
    // stops at y 540 because the bottom control sheet starts
    // at y 672 (128px sheet on desktop); the sheet's white
    // status text and button glyphs are not video.
    set_connected_call(&app, true, false);
    show_call(&app);
    let waiting = snapshot_counts(&app, 680, 800);
    let band = {
        let buf = app.window().take_snapshot().expect("take_snapshot failed");
        let (w, h) = (buf.width() as usize, buf.height() as usize);
        let px = buf.as_slice();
        let mut bright = 0usize;
        let mut blue = 0usize;
        for y in 150..540.min(h) {
            for x in 0..w {
                let p = px[y * w + x];
                if p.r > 150 && p.g > 150 && p.b > 150 {
                    bright += 1;
                }
                if is_blue(p) {
                    blue += 1;
                }
            }
        }
        (bright, blue)
    };
    assert!(
        band.0 < 15_000,
        "waiting state must not show a fake video frame, got {} bright pixels in the video band (a live frame paints 40,000+; the light avatar circle + PiP legitimately paint ~10,300)",
        band.0
    );
    assert!(
        band.1 > 50,
        "waiting state should show the blue avatar ring, got {} blue pixels",
        band.1
    );
    assert_controls_visible(&waiting, true);

    // Audio call: no video area at all — the centred avatar
    // paints (blue ring in the middle band) and the same bottom
    // controls paint.
    set_connected_call(&app, false, false);
    app.set_call_video_status(SharedString::from("Audio call — Opus 48 kHz."));
    show_call(&app);
    let audio = snapshot_counts(&app, 680, 800);
    let center = {
        let buf = app.window().take_snapshot().expect("take_snapshot failed");
        let (w, h) = (buf.width() as usize, buf.height() as usize);
        let px = buf.as_slice();
        let mut bright = 0usize;
        let mut blue = 0usize;
        for y in 300..520.min(h) {
            for x in 0..w {
                let p = px[y * w + x];
                if p.r > 150 && p.g > 150 && p.b > 150 {
                    bright += 1;
                }
                if is_blue(p) {
                    blue += 1;
                }
            }
        }
        (bright, blue)
    };
    assert!(
        center.0 < 15_000,
        "audio call must not show a video area, got {} bright pixels in the centre band (the 120px light avatar circle legitimately paints ~11,300; a video frame would paint 40,000+)",
        center.0
    );
    assert!(
        center.1 > 50,
        "audio call should show the centred blue avatar ring, got {} blue pixels",
        center.1
    );
    assert_controls_visible(&audio, false);

    // Wide window: the video stage still fills the main area
    // (sidebar takes 272px; the stage is the remaining 828px)
    // and the bottom controls paint inside the 720px height.
    // Regression (CI #317): the sidebar's fixed rows sum to a
    // minimum height above 720px, which forced the root row
    // taller than the window and pushed the wide End call
    // button below the viewport (0 red pixels) while the
    // narrow phone layout stayed fine.
    app.window().set_size(slint::PhysicalSize::new(1100, 720));
    set_connected_call(&app, true, true);
    show_call(&app);
    let wide = snapshot_counts(&app, 560, 720);
    assert!(
        wide.non_bg > 150_000,
        "wide call screen should paint the video stage, got {} painted pixels",
        wide.non_bg
    );
    assert!(
        wide.red > 500,
        "wide End call button should paint, got {} red pixels",
        wide.red
    );
}
