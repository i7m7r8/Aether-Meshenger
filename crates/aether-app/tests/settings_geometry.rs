//! Regression test: the Settings page must render at a 360px phone
//! viewport with realistic phone state.
//!
//! The user's phone showed a completely blank Settings page (black
//! screen, only the bottom nav) with a real v2 invite (~190 chars).
//! Root cause: the invite was shown in a single-line read-only
//! `TextInput`, which reports a minimum width of its full text.
//! That widened the Settings `Flickable`'s content past the 360px
//! viewport and pushed the whole page off-screen. Fixed by showing
//! the invite as wrapping text (as the Contacts page already does)
//! and by clamping the Settings `Flickable`'s `content-width` to
//! the viewport width, so no long value in any settings field can
//! widen the page again.
//!
//! The test renders the window headlessly with Slint's testing
//! backend + software renderer and counts painted pixels, so it
//! needs no display and no `SLINT_EMIT_DEBUG_INFO`.
//!
//! The UI is light by default now (Signal palette), so the page
//! background is near-white: "content" below is anything NOT
//! near-white (dark text, grey surfaces, blue controls, the QR),
//! and a blank page paints ~0 content pixels.

use aether::AppWindow;
use slint::{ComponentHandle, SharedString};

/// Painted-pixel counts for the current window contents.
/// `content` counts pixels that are not the near-white page
/// background; `heading_dark` counts dark text pixels in the
/// "Settings & identity" heading strip (y 16..44).
fn snapshot_stats(app: &AppWindow) -> (usize, usize) {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut content = 0usize;
    let mut heading_dark = 0usize;
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            let is_bg = p.r > 235 && p.g > 235 && p.b > 235;
            if !is_bg {
                content += 1;
                if (16..44).contains(&y)
                    && (16..344).contains(&x)
                    && p.r < 100
                    && p.g < 100
                    && p.b < 100
                {
                    heading_dark += 1;
                }
            }
        }
    }
    (content, heading_dark)
}

fn show_settings(app: &AppWindow) {
    // Leave and re-enter the page so the conditional Flickable is
    // (re)instantiated with the current property values, exactly
    // as on the phone when the user taps Settings in the nav.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("settings"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

const LONG_FP: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn long_invite() -> String {
    format!(
        "aether2:7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e@192.168.0.101:40231,10.0.0.5:40231#{LONG_FP}"
    )
}

#[test]
fn settings_page_renders_at_360px_with_realistic_phone_state() {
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

    // Control: the Contacts page renders fine on the phone. If it
    // does not render here either, the harness (not the page) is
    // broken — fail loudly instead of passing vacuously.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (contacts_content, _) = snapshot_stats(&app);
    assert!(
        contacts_content > 5_000,
        "contacts control should render, got {contacts_content} content pixels"
    );

    // Realistic phone state: 64-hex fingerprint, ~190-char v2
    // invite, real QR PNG. This is the exact state that blanked
    // the page (before the fix: ~0 content pixels on the light
    // theme, heading 0).
    app.set_my_fingerprint(SharedString::from(LONG_FP));
    app.set_my_safety_number(SharedString::from("1234 5678 9012"));
    let invite = long_invite();
    // Non-optional: if QR generation or PNG decode breaks, the
    // test must fail here, not silently photograph a QR-less page.
    let png = aether::invite_qr_png(&invite).expect("invite QR PNG should generate");
    app.set_invite_qr_image(
        slint::Image::load_from_data(&png, Some("png")).expect("invite QR PNG should decode"),
    );
    app.set_invite_text(SharedString::from(invite));
    app.set_display_name(SharedString::from("Tester"));

    // Index first (`settings-section == ""`): header, profile
    // hero, nav rows. Heading assertion is unconditional — the
    // 24px bold "Settings" title plus back icon paint several
    // hundred dark pixels in the y16..44 strip; a blanked page
    // paints 0 there (only the bottom nav survives, ~1k content
    // pixels total, none in the strip).
    show_settings(&app);
    let (content, heading) = snapshot_stats(&app);
    assert!(
        content > 5_000,
        "settings index should render with a real v2 invite, got {content} content pixels"
    );
    assert!(
        heading > 100,
        "settings heading should paint, got {heading} dark pixels in the heading strip"
    );

    // The invite/QR live in the "invite" subpage, not the index
    // — open it at phone size. Copy button (180x48 accent) plus
    // the QR's dark modules alone are ~24,000 content pixels and
    // both sit above the 800px fold, so >18,000 proves the
    // subpage painted (the index alone is ~12,500) with margin.
    app.set_settings_section(SharedString::from("invite"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (content, heading) = snapshot_stats(&app);
    assert!(
        content > 18_000,
        "invite section should render at 360x800 with a real v2 invite, got {content} content pixels"
    );
    assert!(
        heading > 100,
        "invite heading should paint, got {heading} dark pixels in the heading strip"
    );

    // The class fix: a long value in ANY settings field must not
    // blank the page again. The relay URL lives in "network" and
    // the backup passphrase in "backup" — photograph those
    // subpages, not the index. The Flickable instantiates all
    // children regardless of fold, so a min-width blowup would
    // push the whole page (heading included) off-screen.
    app.set_relay_url(SharedString::from(
        "https://relay.example.org:3478/a-very-long-path/that-keeps-going/on-and-on/and-on-and-on/and-on-and-on/and-on-and-on/and-on",
    ));
    app.set_backup_passphrase(SharedString::from(
        "correct horse battery staple correct horse battery staple correct horse battery staple correct horse",
    ));
    app.set_settings_section(SharedString::from("network"));
    show_settings(&app);
    let (content, heading) = snapshot_stats(&app);
    assert!(
        content > 3_000,
        "network section should survive a long relay URL, got {content} content pixels"
    );
    assert!(
        heading > 100,
        "network heading should paint with a long relay URL, got {heading} dark pixels"
    );
    app.set_settings_section(SharedString::from("backup"));
    show_settings(&app);
    let (content, heading) = snapshot_stats(&app);
    assert!(
        content > 3_000,
        "backup section should survive a long passphrase, got {content} content pixels"
    );
    assert!(
        heading > 100,
        "backup heading should paint with a long passphrase, got {heading} dark pixels"
    );

    // Settings is an index + subpages now (`settings-section ==
    // ""` paints only the header, profile hero and nav rows;
    // the invite/QR live in "invite"). A tall window on the
    // index only adds white below its ~732px of content
    // (~12,500 content pixels), so photograph the index first,
    // then open the invite subpage: in a tall window its whole
    // content (invite text, QR, buttons) paints — well over
    // 50,000 content pixels in total. The >20,000 and
    // >index+8,000 thresholds keep wide margin against theme
    // restyles while still proving the
    // subpage painted whole. Before the blanking fix the tall
    // window still painted ~0 content pixels.
    app.window().set_size(slint::PhysicalSize::new(360, 4000));
    app.set_settings_section(SharedString::from(""));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (index, _) = snapshot_stats(&app);
    assert!(
        index > 8_000,
        "settings index should paint in a tall window, got {index} content pixels"
    );
    app.set_settings_section(SharedString::from("invite"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let (content, _) = snapshot_stats(&app);
    assert!(
        content > 20_000 && content > index + 8_000,
        "invite section should paint in a tall window, got {content} content pixels (index: {index})"
    );
}
