//! Regression test (slice9): the Contacts page — including the
//! one-time rooms panel/list — must not overflow a 360px phone
//! viewport or clip its right edge.
//!
//! Root cause: `S.ephemeral-room-note` is a full sentence shown as
//! an unwrapped `Text` inside the fixed-height "One-time room QR"
//! button. A single-line Text reports a minimum width of its full
//! text (~700px), which widened the whole Contacts layout past
//! 360px and pushed the right edge off-screen in the user's
//! screenshot. Fixed by wrapping the note (button grows past its
//! 48px minimum) and eliding the page's fixed-cell button/chip/
//! heading labels so no label can widen or paint past its cell.
//!
//! The test renders headlessly (testing backend + software
//! renderer) in a tall 360px window with realistic worst-case
//! state — My QR open (room picker + note), live + revoked rooms,
//! a pending request, a contact and a selected contact, all with
//! over-long names/ids — in English and Bengali, and asserts no
//! content paints in the outer gutters (the page pads 12px, so
//! x < 11 and x > 348 must stay background; the bottom nav strip
//! at the very bottom is excluded).

use aether::{AppWindow, ContactItem, EphemeralRoomItem, PendingContactItem};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

/// (content pixels, left-gutter pixels, right-gutter pixels) for
/// the page area above the bottom navigation strip.
fn gutter_stats(app: &AppWindow) -> (usize, usize, usize) {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    assert_eq!(w, 360);
    let px = buf.as_slice();
    let bg = px[0];
    let is_bg = |p: slint::Rgba8Pixel| {
        (i32::from(p.r) - i32::from(bg.r)).abs() <= 8
            && (i32::from(p.g) - i32::from(bg.g)).abs() <= 8
            && (i32::from(p.b) - i32::from(bg.b)).abs() <= 8
    };
    let (mut content, mut left, mut right) = (0usize, 0usize, 0usize);
    // Exclude the bottom nav (full-width by design).
    for y in 0..h.saturating_sub(90) {
        for x in 0..w {
            if !is_bg(px[y * w + x]) {
                content += 1;
                if x < 11 {
                    left += 1;
                }
                if x > 348 {
                    right += 1;
                }
            }
        }
    }
    (content, left, right)
}

#[test]
fn contacts_and_rooms_fit_360px_en_and_bn() {
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some(SharedString::from("software")),
        },
    )))
    .expect("platform already initialized");
    let app = AppWindow::new().unwrap();
    // Tall window: the whole page (rooms, SOS, lists, selected
    // contact) paints in one snapshot, no scrolling needed.
    app.window().set_size(slint::PhysicalSize::new(360, 6000));
    app.show().unwrap();
    populate_worst_case_state(&app);

    for lang in ["en", "bn"] {
        app.set_language(SharedString::from(lang));
        // Leave and re-enter so the conditional page is
        // (re)instantiated with current values, as on the phone.
        app.set_current_page(SharedString::from("chats"));
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
        app.set_current_page(SharedString::from("contacts"));
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(300));
        let (content, left, right) = gutter_stats(&app);
        assert!(
            content > 20_000,
            "contacts page ({lang}) should paint, got {content} content pixels"
        );
        assert_eq!(
            right, 0,
            "contacts/rooms ({lang}) must not clip the right edge at 360px: \
             {right} content pixels in x>348 gutter"
        );
        assert_eq!(
            left, 0,
            "contacts/rooms ({lang}) must not overflow the left edge at 360px: \
             {left} content pixels in x<11 gutter"
        );
    }
}

/// Populate realistic worst-case Contacts state (over-long
/// names/ids, My QR open, live + pending rooms).
fn populate_worst_case_state(app: &AppWindow) {
    let long = "Averylongcontactnamethatexceedstheviewportwidthsignificantly";
    app.set_contacts(ModelRc::new(VecModel::from(vec![ContactItem {
        name: SharedString::from(long),
        peer_id: SharedString::from(
            "aether2:7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e@192.168.0.101:40231",
        ),
        safety_number: SharedString::from("1234 5678 9012 3456 7890 1234"),
        blocked: true,
        trust_label: SharedString::from("Verified · safety number checked in person"),
        presence_known: true,
        presence_state: SharedString::from("online"),
        presence_label: SharedString::from("Online now · last seen just now"),
        initial: SharedString::from("A"),
        avatar_index: 1,
    }])));
    app.set_pending_contacts(ModelRc::new(VecModel::from(vec![PendingContactItem {
        name: SharedString::from(long),
        peer_id: SharedString::from("peer-pending-1"),
        greeting: SharedString::from(
            "Hello, I would like to connect with you on Aether please accept",
        ),
        initial: SharedString::from("A"),
        avatar_index: 2,
        fingerprint: SharedString::from("0123456789abcdef…"),
        safety_number: SharedString::from("1234 5678 9012"),
    }])));
    app.set_ephemeral_rooms(ModelRc::new(VecModel::from(vec![
        EphemeralRoomItem {
            id: SharedString::from("room-1"),
            pseudonym: SharedString::from("quiet-otter-very-long-pseudonym-name"),
            status: SharedString::from("Active — waiting for scan"),
            detail: SharedString::from(
                "Expires in 6 days 23 hours · created just now · one scan only",
            ),
            revocable: true,
            peer_id: SharedString::default(),
            pending_accept: false,
        },
        // Redeemed + PendingIncoming: Accept/Decline on the
        // room row must fit 360px beside the pseudonym.
        EphemeralRoomItem {
            id: SharedString::from("room-2"),
            pseudonym: SharedString::from("brave-fox"),
            status: SharedString::from("Redeemed — waiting for your accept"),
            detail: SharedString::from("Expires in 9 min"),
            revocable: false,
            peer_id: SharedString::from("peer-pending-1"),
            pending_accept: true,
        },
    ])));
    app.set_invite_text(SharedString::from(
        "aether2:7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e@192.168.0.101:40231,10.0.0.5:40231#0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    app.set_invite_input(SharedString::from(
        "aether2:7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e@192.168.0.101:40231#0123456789abcdef",
    ));
    app.set_peer_search_input(SharedString::from(
        "7f3a9c1e5b8d2f4a6c0e9d8b7a5f3c2e1d0a9b8c7d6e5f4a3b2c1d0e",
    ));
    app.set_peer_search_status(SharedString::from(
        "Found a peer on the DHT — check the safety number before messaging",
    ));
    app.set_peer_search_result(SharedString::from("peer-found"));
    app.set_peer_search_invite(SharedString::from("aether2:invite"));
    // My QR open: this is the state in the clipped screenshot
    // (room expiry chips + one-time room button + note).
    app.set_my_qr_visible(true);
    app.set_sos_circle_text(SharedString::from(
        "Trusted circle: Averylongcontactnamethatexceeds, Anotherverylongnamehere",
    ));
    app.set_selected_contact(SharedString::from("peer-pending-1"));
    app.set_contact_rename_input(SharedString::from(long));
    app.set_contacts_error(SharedString::from(
        "Could not add that contact: the invite has expired or was already used once",
    ));
}
