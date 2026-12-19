//! Regression test: the chats header must fit a 360px phone
//! viewport with a chat open.
//!
//! The header used to be a single row (back + title + Call +
//! Video). At 360px the title would not elide small enough, so
//! the Video button was pushed past the right edge and its label
//! clipped ("Video (audio only for now" cut off — confirmed by a
//! headless snapshot before the fix). The header is now one row
//! on narrow screens (back + avatar + name/status + audio-call +
//! video-call + ⋯ menu), so nothing may paint past the viewport's
//! right edge in that row. The UI is light by default now
//! (Signal palette), so the page background is near-white and the
//! "background" predicate is near-white, not near-black.

use aether::AppWindow;
use slint::{ComponentHandle, SharedString};

fn is_background(p: slint::Rgba8Pixel) -> bool {
    // Light-theme page background #FFFFFF and the light surface
    // fills (#F6F6F6, #EFEFEF) are all above these levels;
    // dark text and the blue/grey buttons are below them.
    p.r > 235 && p.g > 235 && p.b > 235
}

#[test]
fn chat_header_fits_360px_with_a_chat_open() {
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
    app.set_current_page(SharedString::from("chats"));
    app.set_current_chat(SharedString::from("Alice Longname Test"));
    app.set_current_chat_kind(SharedString::from("direct"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    assert_eq!((w, h), (360, 800));
    let px = buf.as_slice();
    // The header row (back + avatar + name + call buttons +
    // ⋯ menu) occupies roughly y 12..56. Nothing in it may touch
    // the last 4 columns: before the fix the Video button bled
    // past x=360 here.
    let mut bleeding = 0usize;
    for y in 12..56 {
        for x in 356..360 {
            if !is_background(px[y * w + x]) {
                bleeding += 1;
            }
        }
    }
    assert_eq!(
        bleeding, 0,
        "header must not bleed past the right edge at 360px, got {bleeding} non-background pixels in the last 4 columns of the first header row"
    );
    // Sanity: the header did render (back button + avatar +
    // title + call buttons paint).
    let mut painted = 0usize;
    for y in 12..56 {
        for x in 0..360 {
            if !is_background(px[y * w + x]) {
                painted += 1;
            }
        }
    }
    assert!(
        painted > 500,
        "header should paint at 360px, got {painted} non-background pixels in the first header row"
    );
}
