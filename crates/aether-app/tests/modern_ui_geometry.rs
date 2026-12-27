//! Regression test (Modern UI): the chat list, message bubbles,
//! profile overlay, organised Settings and empty states must all
//! render at a 360px phone viewport.
//!
//! One test, one window: the headless testing backend supports a
//! single window per test binary (a second `AppWindow::new()` in
//! the same process falls back to winit and fails headless), so
//! every phase below reuses the same window, exactly as
//! `call_screen_geometry.rs` does.
//!
//! Headless geometry pattern, as in `call_screen_geometry.rs` /
//! `settings_geometry.rs`: Slint's testing backend + software
//! renderer, `take_snapshot()` pixel counts. Colour keys (all
//! from the Signal palette, light by default): page background
//! near-white #FFFFFF; Signal blue #2C6BED (unread badge, sender
//! bubbles, verified pill, Add Contact, toggles, section
//! accents); teal #00D09C (presence / verified / seen). "Content" is anything not near-white.

use aether::{
    AlbumCellItem, AlbumRowItem, AppWindow, ChatItem, MessageItem, PollOptionItem, VoiceChapterItem,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

#[derive(Default, Debug)]
struct Counts {
    non_bg: usize,
    blue: usize,
    amber: usize,
}

fn is_bg(p: slint::Rgba8Pixel) -> bool {
    // Near-white page background and light surface fills.
    p.r > 235 && p.g > 235 && p.b > 235
}

fn is_blue(p: slint::Rgba8Pixel) -> bool {
    // Signal blue #2C6BED (44, 107, 237). Excludes white text
    // (all channels high) and dark text (all channels low).
    p.b >= 180 && p.r < 120 && p.g >= 60 && p.g <= 170
}

fn is_amber(p: slint::Rgba8Pixel) -> bool {
    // Accent swatch #E8A13A (232, 161, 58).
    p.r > 200 && p.g > 150 && p.b < 100
}

fn snapshot_counts(app: &AppWindow) -> Counts {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut counts = Counts::default();
    for y in 0..h {
        for x in 0..w {
            let p = px[y * w + x];
            if !is_bg(p) {
                counts.non_bg += 1;
                if is_blue(p) {
                    counts.blue += 1;
                }
                if is_amber(p) {
                    counts.amber += 1;
                }
            }
        }
    }
    counts
}

/// Count blue pixels in one rectangle (x0..x1, y0..y1).
fn count_blue_in_rect(app: &AppWindow, x0: usize, x1: usize, y0: usize, y1: usize) -> usize {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut n = 0usize;
    for y in y0..y1.min(h) {
        for x in x0..x1.min(w) {
            if is_blue(px[y * w + x]) {
                n += 1;
            }
        }
    }
    n
}

fn tick(ms: u64) {
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(ms));
}

fn show_page(app: &AppWindow, page: &str) {
    app.set_current_page(SharedString::from("contacts"));
    tick(100);
    app.set_current_page(SharedString::from(page));
    tick(200);
}

fn chat(name: &str, last: &str, time: &str, unread: i32) -> ChatItem {
    ChatItem {
        id: SharedString::from(name),
        name: SharedString::from(name),
        last_message: SharedString::from(last),
        time: SharedString::from(time),
        unread,
        unread_text: SharedString::from(if unread > 99 {
            "99+".to_string()
        } else {
            unread.to_string()
        }),
        initial: SharedString::from(
            name.chars()
                .next()
                .map_or("?".to_string(), |c| c.to_uppercase().collect()),
        ),
        online: true,
        presence_known: true,
        presence_label: SharedString::from("Online · LAN"),
        // Matches the online badge above: production
        // `presence_badge_for` sets this code to "online"
        // exactly when `online` is true.
        presence_state: SharedString::from("online"),
        typing: false,
        typing_text: SharedString::from(""),
        avatar_index: 0,
        verified: false,
        archived: false,
        muted: false,
        mute_label: SharedString::from(""),
        reminder_label: SharedString::from(""),
        pinned: false,
        section: SharedString::from(""),
        trust_label: SharedString::from("Accepted · unverified"), // slice4
        // No typing, draft or failed send in this fixture, so
        // production `preview_kind` reduces to message/empty
        // from whether a last message exists.
        preview_kind: SharedString::from(if last.is_empty() { "empty" } else { "message" }),
        draft_text: SharedString::from(""),
    }
}

fn message(id: &str, sender: &str, text: &str, is_mine: bool, status: &str) -> MessageItem {
    MessageItem {
        id: SharedString::from(id),
        sender: SharedString::from(sender),
        text: SharedString::from(text),
        is_mine,
        time: SharedString::from("12:30"),
        date_label: SharedString::from(""),
        cluster: SharedString::from("single"),
        status: SharedString::from(status),
        kind: SharedString::from("text"),
        media_label: SharedString::from(""),
        image: slint::Image::default(),
        has_image: false,
        reactions: SharedString::from(""),
        reply_quote: SharedString::from(""),
        voice_playing: false,
        edited: false,
        deleted: false,
        forwarded_from: SharedString::from(""),
        expiry_hint: SharedString::from(""),
        download_progress: -1.0,
        transfer_label: SharedString::from(""),
        voice_waveform: ModelRc::new(VecModel::from(Vec::<f32>::new())),
        voice_chapters: ModelRc::new(VecModel::from(Vec::<VoiceChapterItem>::new())),
        voice_chapter_note: SharedString::from(""),
        voice_chapters_ready: true,
        poll_options: ModelRc::new(VecModel::from(Vec::<PollOptionItem>::new())),
        poll_closed: false,
        poll_can_close: false,
        video_note_playing: false,
        video_note_image: slint::Image::default(),
        video_note_has_image: false,
        video_note_progress: -1.0,
        seen_label: SharedString::from(""),
        views_label: SharedString::from(""),
        pinned: false,
        selected: false,
        retry_label: SharedString::from(""),
        album_rows: ModelRc::new(VecModel::from(Vec::<AlbumRowItem>::new())),
        album_label: SharedString::from(""),
        album_columns: 0,
    }
}

/// One grouped album bubble: five cells in three columns
/// (rows 3 + 2), captions on cells 1 and 3.
fn album_message() -> MessageItem {
    let cell = |index: i32, caption: &str| AlbumCellItem {
        id: SharedString::from(format!("album-{index}")),
        label: SharedString::from(format!("{}/5", index + 1)),
        caption: SharedString::from(caption),
        image: slint::Image::default(),
        has_image: false,
        index,
        count: 5,
    };
    let mut item = message("album-0", "Alice", "", false, "delivered");
    item.kind = SharedString::from("album");
    item.album_label = SharedString::from("Album 5/5");
    item.album_columns = 3;
    item.album_rows = ModelRc::new(VecModel::from(vec![
        AlbumRowItem {
            cells: ModelRc::new(VecModel::from(vec![
                cell(0, "first"),
                cell(1, ""),
                cell(2, "third"),
            ])),
        },
        AlbumRowItem {
            cells: ModelRc::new(VecModel::from(vec![cell(3, ""), cell(4, "")])),
        },
    ]));
    item
}

#[test]
#[expect(clippy::too_many_lines)]
fn modern_ui_renders_chat_list_bubbles_profiles_settings_and_empty_states() {
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some(SharedString::from("software")),
        },
    )))
    .expect("platform already initialized");
    let app = AppWindow::new().unwrap();
    // white-default: a fresh window is light before any
    // settings restore; dark is opt-in only.
    assert!(
        !app.get_theme_dark(),
        "white-default: theme-dark must default false"
    );
    app.window().set_size(slint::PhysicalSize::new(360, 800));
    app.show().unwrap();

    // --- Chat list: avatars, unread badge, previews, times. ---
    app.set_chats(ModelRc::new(VecModel::from(vec![
        chat("Alice", "Hello there — see you soon", "12:30", 3),
        chat("Bob", "", "09:00", 0),
    ])));
    app.set_current_page(SharedString::from("chats"));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 2_000,
        "chat list should render, got {} content pixels",
        counts.non_bg
    );
    // The blue unread badge (24px circle) + the "Me" avatar's
    // blue ring: far more blue than a bare list would paint.
    assert!(
        counts.blue > 100,
        "chat list should paint the blue unread badge / avatar ring, got {} blue pixels",
        counts.blue
    );
    // The unread badge itself: blue in the rows' right edge
    // (x 300..360), below the header/search/folder tabs and
    // above the bottom nav — the badge circle plus the blue
    // unread time. The folder-tab pill and compose button are
    // blue too, but they sit left / above this band.
    let badge_blue = count_blue_in_rect(&app, 300, 360, 150, 700);
    assert!(
        badge_blue > 200,
        "unread chat row should paint the blue badge / time at the right edge, got {badge_blue} blue pixels in the rows band"
    );
    // Open the unread chat: the empty conversation shows the
    // "End-to-end encrypted" pill in blue, and the header
    // paints — the list badge is gone with the list, so the
    // pill is what keeps blue on screen.
    app.set_current_chat(SharedString::from("Alice"));
    app.set_current_chat_kind(SharedString::from("direct"));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.blue > 50,
        "open unread chat should keep blue on screen (encryption pill), got {} blue pixels",
        counts.blue
    );

    // --- Search empty state: "Clear search", no Add Contact. ---
    app.set_current_chat(SharedString::from(""));
    app.set_chats(ModelRc::new(VecModel::from(Vec::<ChatItem>::new())));
    // Production Rust sets this on first refresh; without it
    // the sidebar paints the loading state and the empty
    // state (Add Contact / Clear search) never instantiates.
    app.set_chats_loaded(true);
    app.set_current_page(SharedString::from("chats"));
    tick(200);
    // No search: the empty state paints, including the blue
    // "Add Contact" pill. The pill is measured in the
    // empty-state band only (x 80..280, y 320..640): whole-
    // screen blue is not differential, because searching
    // reveals the filter-chip row whose default-selected
    // "All" / "Any date" chips are blue, which offsets the
    // removed pill. The band excludes the folder-tab pill,
    // the chip row and the bottom nav; the grey FABs sit at
    // x >= 288.
    let plain = snapshot_counts(&app);
    let plain_pill = count_blue_in_rect(&app, 80, 280, 320, 640);
    assert!(
        plain.non_bg > 2_000,
        "empty chat list should render, got {} content pixels",
        plain.non_bg
    );
    assert!(
        plain_pill > 3_000,
        "empty chat list should show the blue Add Contact pill, got {plain_pill} blue pixels in the empty-state band"
    );
    // With a search that matches nothing: the empty state
    // paints instead, with the grey "Clear search" pill —
    // and no blue Add Contact pill in the band.
    app.set_search_text(SharedString::from("zzz-no-match"));
    tick(200);
    let searched = snapshot_counts(&app);
    let searched_pill = count_blue_in_rect(&app, 80, 280, 320, 640);
    assert!(
        searched.non_bg > 2_000,
        "search empty state should render, got {} content pixels",
        searched.non_bg
    );
    assert!(
        plain_pill > searched_pill + 3_000,
        "search empty state must drop the blue Add Contact pill, plain band has {plain_pill} blue pixels vs searched band {searched_pill}"
    );
    app.set_search_text(SharedString::from(""));

    // --- Message bubbles: blue own bubbles, grey peer bubble. ---
    app.set_current_chat(SharedString::from("Alice"));
    app.set_current_chat_kind(SharedString::from("direct"));
    app.set_current_chat_initial(SharedString::from("A"));
    app.set_messages(ModelRc::new(VecModel::from(vec![
        // Date separator: the first message of the day carries
        // the label, so the pill above it must paint.
        {
            let mut m1 = message("m1", "Me", "Hello Alice", true, "read");
            m1.date_label = SharedString::from("Today");
            m1
        },
        message("m2", "Alice", "Hi! How are you?", false, "delivered"),
        message("m3", "Me", "Still sending…", true, "queued"),
    ])));
    show_page(&app, "chats");
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 5_000,
        "conversation should render, got {} content pixels",
        counts.non_bg
    );
    // Two own messages paint blue sender bubbles; the peer
    // message is light grey. White "✓✓ Read" ticks sit on the
    // blue, so blue fill is the check — not the tick colour.
    assert!(
        counts.blue > 5_000,
        "own messages should paint blue sender bubbles, got {} blue pixels",
        counts.blue
    );

    // --- Album photo grid: one bubble, five cells. ---
    app.set_messages(ModelRc::new(VecModel::from(vec![album_message()])));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 20_000,
        "album grid cells should paint at 360px, got {} content pixels",
        counts.non_bg
    );

    // --- Empty conversation: "No messages yet" + E2E pill. ---
    app.set_messages(ModelRc::new(VecModel::from(Vec::<MessageItem>::new())));
    tick(200);
    let counts = snapshot_counts(&app);
    assert!(
        counts.non_bg > 2_000,
        "empty conversation should render, got {} content pixels",
        counts.non_bg
    );
    // The "End-to-end encrypted" pill is blue text on a blue rim.
    assert!(
        counts.blue > 50,
        "empty conversation should paint the blue encryption pill, got {} blue pixels",
        counts.blue
    );

    // --- Profile overlay: own, then verified peer, then closed. ---
    // Settings baseline (no overlay). Closing the overlay must
    // return the page to exactly this.
    show_page(&app, "settings");
    let settings_baseline = snapshot_counts(&app);
    app.set_profile_visible(true);
    app.set_profile_kind(SharedString::from("own"));
    app.set_profile_name(SharedString::from("Tester"));
    app.set_profile_initial(SharedString::from("T"));
    app.set_profile_peer_id(SharedString::from(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    app.set_profile_safety_number(SharedString::from("1234 5678 9012"));
    app.set_profile_path(SharedString::from(
        "This device · your identity — no server, no account",
    ));
    show_page(&app, "settings");
    let own = snapshot_counts(&app);
    assert!(
        own.non_bg > 2_000,
        "own profile overlay should render, got {} content pixels",
        own.non_bg
    );
    assert!(
        own.blue > 100,
        "own profile should paint the blue avatar ring, got {} blue pixels",
        own.blue
    );
    // Peer profile, verified: the teal "✓ Verified" pill paints
    // (blue ring/avatar accents still paint around it).
    app.set_profile_kind(SharedString::from("peer"));
    app.set_profile_name(SharedString::from("Alice"));
    app.set_profile_initial(SharedString::from("A"));
    app.set_profile_peer_id(SharedString::from("alice-endpoint-id"));
    app.set_profile_verified(true);
    app.set_profile_path(SharedString::from("Direct P2P · direct address known"));
    tick(200);
    let peer = snapshot_counts(&app);
    assert!(
        peer.blue > 50,
        "verified peer profile should paint the blue Verified pill, got {} blue pixels",
        peer.blue
    );
    // Closing the overlay removes it: the page returns to the
    // pre-overlay baseline.
    app.set_profile_visible(false);
    tick(200);
    let closed = snapshot_counts(&app);
    assert!(
        closed.amber.abs_diff(settings_baseline.amber) < 100,
        "closed profile overlay should restore the Settings page, got {} amber pixels (baseline: {})",
        closed.amber,
        settings_baseline.amber
    );

    // --- Organised Settings: grouped sections, plus the
    // push-notifications section in MESSAGES & PRIVACY. ---
    app.set_my_fingerprint(SharedString::from(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    app.set_my_safety_number(SharedString::from("1234 5678 9012"));
    app.set_display_name(SharedString::from("Tester"));
    // The push status + endpoint texts only paint when the
    // properties are set, so set realistic values: the
    // not-registered status from `push_status_text` and a
    // UnifiedPush endpoint description as
    // `PushEndpoint::describe` produces it.
    app.set_push_status(SharedString::from(
        "Push: not registered — no UnifiedPush distributor found on this device yet. Install one (e.g. ntfy) and AetherMesh will register automatically.",
    ));
    app.set_push_endpoint(SharedString::from("UnifiedPush via ntfy.example.com"));
    // Settings is an index + subpages (`settings-section == ""`
    // paints only the header, profile hero and nav rows; every
    // control lives in a subpage). The push block above is in
    // "privacy", so photograph the index first, then open the
    // subpage — a tall window alone only adds white below the
    // ~732px index (CI787: 12,583 content pixels).
    app.window().set_size(slint::PhysicalSize::new(360, 4000));
    tick(200);
    let index = snapshot_counts(&app);
    assert!(
        index.non_bg > 8_000,
        "settings index should paint in a tall window, got {} content pixels",
        index.non_bg
    );
    // Blue on the index: the 56px hero avatar circle alone is
    // ~2,200 blue pixels.
    assert!(
        index.blue > 1_500,
        "settings index should paint the blue hero avatar, got {} blue pixels",
        index.blue
    );
    app.set_settings_section(SharedString::from("privacy"));
    tick(200);
    let counts = snapshot_counts(&app);
    // The Register/Unregister/Copy row is three ~104x44 filled
    // buttons (~13,500 content pixels) the index does not have,
    // on top of the section's toggles, chips and text.
    assert!(
        counts.non_bg > index.non_bg + 4_000,
        "privacy section should paint beyond the index, got {} content pixels vs index {}",
        counts.non_bg,
        index.non_bg
    );
    // The push section paints blue controls when notifications
    // are on: the Register button (~4,300 blue pixels) plus the
    // on-state Notifications toggle pill (~950).
    assert!(
        counts.blue > 3_500,
        "push section should paint the blue Notifications toggle + Register button, got {} blue pixels",
        counts.blue
    );
}
