//! Regression tests: a live GROUP call must render as a live
//! call at a 360px phone viewport — tile grid, header with
//! duration + roster + security line, and working-looking
//! controls (camera / mute / more / end) inside the viewport.
//!
//! The P0 this guards: a group session has no 1:1
//! `state.call` object, so a `sync_call_ui` that only looks
//! at the 1:1 call falls into its idle branch (state
//! "idle", duration cleared, security cleared) while the
//! group tiles still render — the stage shows people but
//! `call-controls-live` is false, so mute/camera/more
//! vanish and only End remains; the mute/camera handlers
//! and `announce_media_state` likewise early-returned on
//! the missing 1:1 call, so even a visible button would
//! have been dead for group-only calls.
//!
//! Two layers:
//! 1. Geometry: render the window headlessly (Slint testing
//!    backend + software renderer, same harness as
//!    `call_screen_geometry.rs`) in the UI state a correct
//!    live-group sync must produce (tiles + connecting /
//!    connected code + duration + group security text) and
//!    count painted pixels at 360x800.
//! 2. Structural source guards for the Rust/Slint wiring
//!    the render test cannot reach (it sets properties
//!    directly, bypassing `sync_call_ui`): group controls
//!    must not be gated solely by the 1:1 state — either
//!    Slint derives liveness from the group tiles or
//!    `sync_call_ui` has a live-group branch that sets a
//!    live state code; `announce_media_state` must reach
//!    the group broadcast without a 1:1 call; the mute /
//!    camera handlers must have a group fallback; the
//!    active-call header must bind duration, roster and a
//!    security line that is reachable in group mode.
//!    The guards accept either implementation shape
//!    (Slint-side or Rust-side) and only fail when neither
//!    is present.

use aether::{AppWindow, GroupTileItem};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

// ---------------------------------------------------------------------
// Geometry layer
// ---------------------------------------------------------------------

/// Painted-pixel counts inside one horizontal band. The call
/// stage is black (`col-camera` #000000) and the control
/// sheet is #1B1B21, so anything brighter than near-black is
/// real content; `bright` is white (QR modules / white
/// text), `red` is the End call button (#dc2626).
#[derive(Default, Debug)]
struct Band {
    non_bg: usize,
    bright: usize,
    red: usize,
    min_x: usize,
    max_x: usize,
}

fn band_counts(app: &AppWindow, y0: usize, y1: usize) -> Band {
    let buf = app.window().take_snapshot().expect("take_snapshot failed");
    let (w, h) = (buf.width() as usize, buf.height() as usize);
    let px = buf.as_slice();
    let mut band = Band {
        min_x: usize::MAX,
        ..Default::default()
    };
    for y in y0..y1.min(h) {
        for x in 0..w {
            let p = px[y * w + x];
            if p.r <= 40 && p.g <= 60 && p.b <= 40 {
                continue;
            }
            band.non_bg += 1;
            if p.r > 150 && p.g > 150 && p.b > 150 {
                band.bright += 1;
            }
            if p.r > 150 && p.g < 100 && p.b < 100 {
                band.red += 1;
            }
            band.min_x = band.min_x.min(x);
            band.max_x = band.max_x.max(x);
        }
    }
    band
}

fn show_call(app: &AppWindow) {
    // Leave and re-enter the page so the conditional call
    // layout is (re)instantiated with the current property
    // values, exactly as on the phone.
    app.set_current_page(SharedString::from("contacts"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(100));
    app.set_current_page(SharedString::from("call"));
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(200));
}

/// A real PNG image to stand in for a decoded tile frame.
fn frame_image(seed: &str) -> slint::Image {
    let invite = format!("aether2:{seed}@192.168.0.101:40231#0123456789abcdef");
    aether::invite_qr_png(&invite)
        .map_or_default(|png| slint::Image::load_from_data(&png, Some("png")).unwrap_or_default())
}

fn group_tiles(video: bool) -> ModelRc<GroupTileItem> {
    let names = ["Alice", "Bob", "Carol", "Dave"];
    let tiles: Vec<GroupTileItem> = names
        .iter()
        .enumerate()
        .map(|(i, name)| GroupTileItem {
            peer_id: SharedString::from(format!("peer-{i}")),
            name: SharedString::from(*name),
            image: if video {
                frame_image(name)
            } else {
                slint::Image::default()
            },
            live: video,
            speaking: i == 0,
            level: if i == 0 { 0.5 } else { 0.0 },
            ring: if i == 0 { 0.7 } else { 0.0 },
            spotlight: false,
            muted: i == 3,
            pinned: false,
            hand_raised: false,
            moderator: i == 0,
            presence: SharedString::from("active"),
            transport: SharedString::from("connected"),
            volume: 1.0,
        })
        .collect();
    ModelRc::new(VecModel::from(tiles))
}

/// The UI state a correct live-group `sync_call_ui` must
/// produce: group tiles/roster/security populated AND a
/// live state code (never "idle" while the session lives).
fn set_live_group_call(app: &AppWindow, video: bool, connected: bool) {
    app.set_incoming_call(false);
    app.set_call_peer(SharedString::from("Family"));
    app.set_call_peer_initial(SharedString::from("F"));
    app.set_call_state_code(SharedString::from(if connected {
        "connected"
    } else {
        "connecting"
    }));
    app.set_call_state(SharedString::from(if connected {
        "Connected"
    } else {
        "Connecting"
    }));
    app.set_call_is_video(video);
    app.set_call_muted(false);
    app.set_call_camera_off(false);
    app.set_call_duration(SharedString::from(if connected { "03:12" } else { "" }));
    app.set_call_security_code(SharedString::from("group-e2e"));
    app.set_call_security_text(SharedString::from("End-to-end encrypted group call"));
    app.set_group_call_roster(SharedString::from("Alice, Bob, Carol, Dave · 5 people"));
    app.set_group_call_capacity(SharedString::from(""));
    app.set_group_call_authorship(SharedString::from(""));
    app.set_group_call_tiles(group_tiles(video));
    app.set_call_video_status(SharedString::from(if video {
        "Camera — 1080p"
    } else {
        "Audio call — Opus 48 kHz."
    }));
    app.set_call_error(SharedString::from(""));
}

/// Bottom control strip at 360x800 (sheet + status line):
/// the red End circle paints and the live controls (camera /
/// mute / more / end on video, mute / more / end on audio)
/// spread across the bar instead of collapsing to End alone
/// — the exact P0 symptom when `call-controls-live` stayed
/// false for a group-only call.
fn assert_group_controls_visible(app: &AppWindow, state: &str) {
    let bottom = band_counts(app, 640, 800);
    assert!(
        bottom.red > 500,
        "{state}: End call button should paint in the bottom strip, got {} red pixels ({bottom:?})",
        bottom.red
    );
    assert!(
        bottom.min_x <= 90,
        "{state}: group controls should start near the left (camera/mute), leftmost painted x is {} — controls gated off? ({bottom:?})",
        bottom.min_x
    );
    assert!(
        bottom.max_x >= 270,
        "{state}: group controls should reach near the right (more/end), rightmost painted x is {} ({bottom:?})",
        bottom.max_x
    );
}

#[test]
fn live_group_call_renders_tiles_header_and_controls_at_360px() {
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some(SharedString::from("software")),
        },
    )))
    .expect("platform already initialized");
    let app = AppWindow::new().expect("AppWindow::new failed");
    app.window().set_size(slint::PhysicalSize::new(360, 800));
    app.show().expect("show failed");

    // Connected group video call: 2x2 tile grid fills the
    // stage between header and filmstrip/control sheet.
    set_live_group_call(&app, true, true);
    show_call(&app);
    let tiles = band_counts(&app, 120, 560);
    assert!(
        tiles.non_bg > 40_000,
        "group tile grid should paint at 360x800, got {} non-background pixels in the tile band ({tiles:?})",
        tiles.non_bg
    );
    // Header (group-compact, 68px on desktop): group name +
    // live duration are white text; roster rides below.
    let header = band_counts(&app, 8, 68);
    assert!(
        header.bright > 100,
        "group header (name + duration) should paint white, got {} bright pixels ({header:?})",
        header.bright
    );
    assert_group_controls_visible(&app, "connected group video");

    // Connecting (legs still ringing/joining, no duration
    // yet): controls must already be live — mute/end while
    // joining is the whole point — not Idle-dead.
    set_live_group_call(&app, true, false);
    show_call(&app);
    assert_group_controls_visible(&app, "connecting group video");

    // Reconnecting (a leg dropped, session still live):
    // controls stay live so the user can mute/end while
    // the transport recovers.
    set_live_group_call(&app, true, true);
    app.set_call_state_code(SharedString::from("reconnecting"));
    app.set_call_state(SharedString::from("Reconnecting…"));
    show_call(&app);
    assert_group_controls_visible(&app, "reconnecting group video");

    // Group audio call: name tiles (no fake video), same
    // live controls minus camera.
    set_live_group_call(&app, false, true);
    show_call(&app);
    let tiles = band_counts(&app, 120, 560);
    assert!(
        tiles.non_bg > 40_000,
        "group audio name tiles should paint at 360x800, got {} non-background pixels ({tiles:?})",
        tiles.non_bg
    );
    assert_group_controls_visible(&app, "connected group audio");
}

// ---------------------------------------------------------------------
// Structural layer: wiring the render test cannot reach
// ---------------------------------------------------------------------

fn source(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Source slice from `start` marker to the next `end`
/// marker after it (or EOF).
fn slice_between<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let from = src
        .find(start)
        .unwrap_or_else(|| panic!("marker {start:?} not found"));
    let rest = &src[from..];
    match rest[start.len()..].find(end) {
        Some(off) => &rest[..start.len() + off],
        None => rest,
    }
}

#[test]
fn group_controls_not_gated_solely_by_one_to_one_state() {
    let slint_src = source("ui/app.slint");
    let lib_src = source("src/lib.rs");

    // Shape A (Slint-side): liveness derived from the group
    // tiles/roster, or a dedicated group-controls property
    // the buttons actually use.
    let controls_live_def = slice_between(&slint_src, "call-controls-live:", ";");
    let slint_side = controls_live_def.contains("group-call-tiles")
        || controls_live_def.contains("group-call-roster")
        || controls_live_def.contains("group-mode")
        || slint_src.matches("group-controls-live").count() >= 3;

    // Shape B (Rust-side): `sync_call_ui` has a live-group
    // branch — a group-liveness check that sets a live
    // state code ("connected"/"connecting") without an
    // intervening `return;` (the readiness-pill check in
    // the idle branch returns first and must not count),
    // or a group state-code helper it delegates to.
    let sync = slice_between(
        &lib_src,
        "fn sync_call_ui(",
        "\n/// The call screen's video status",
    );
    let mut rust_side = sync.contains("group_call_state_code")
        || sync.contains("group_call_ui_state")
        || sync.contains("sync_group_call_ui");
    if !rust_side {
        for (idx, _) in sync.match_indices("group_call_live") {
            let window = &sync[idx..(idx + 1600).min(sync.len())];
            if let Some(setter) = window.find("set_call_state_code") {
                let before_setter = &window[..setter];
                let sets_live = window[setter..].contains("\"connected\"")
                    || window[setter..].contains("\"connecting\"");
                if sets_live && !before_setter.contains("return;") {
                    rust_side = true;
                    break;
                }
            }
        }
    }

    assert!(
        slint_side || rust_side,
        "group controls are gated solely by the 1:1 call state: Slint \
         `call-controls-live` ignores the group tiles and `sync_call_ui` \
         has no live-group branch setting a connected/connecting code, \
         so a live group call (no 1:1 `state.call`) renders Idle with \
         mute/camera/more hidden"
    );
}

#[test]
fn active_group_header_binds_duration_roster_and_security() {
    let slint_src = source("ui/app.slint");
    let active = slice_between(&slint_src, "ACTIVE CALL", "\u{0}");
    assert!(
        active.contains("text: call-duration;"),
        "active-call header must bind the live duration text"
    );
    assert!(
        active.contains("text: group-call-roster;"),
        "active-call header must bind the group roster text"
    );
    // A security line reachable in group mode: an
    // `if ... call-security-text != ""` render in the
    // active-call section that is not guarded by
    // `!group-mode` (the incoming-call screen's line does
    // not count — it is before the ACTIVE CALL section).
    let security_reachable_in_group = active.lines().any(|line| {
        line.contains("call-security-text != \"\"")
            && line.contains("if ")
            && !line.contains("!group-mode")
    });
    assert!(
        security_reachable_in_group,
        "call security line is unreachable in group mode (only \
         `!group-mode && call-security-text` render in the active-call \
         section), so a live group call shows no E2E/security status"
    );
}

#[test]
fn announce_media_state_reaches_group_broadcast_without_one_to_one_call() {
    let lib_src = source("src/lib.rs");
    let announce = slice_between(
        &lib_src,
        "fn announce_media_state(",
        "\n/// Accept the pending incoming call",
    );
    let broadcast = announce
        .find("broadcast_local_media_state")
        .expect("announce_media_state must broadcast to the group roster");
    let before_broadcast = &announce[..broadcast];
    assert!(
        !before_broadcast.contains("return;")
            || before_broadcast.contains("group_call_live")
            || before_broadcast.contains("group_call_ui_state"),
        "announce_media_state early-returns before the group broadcast \
         when there is no 1:1 call, so mute/camera toggles in a \
         group-only call never reach the roster"
    );
}

/// Handler segment plus the bodies of same-file helper
/// functions it delegates to (`toggle_mute_locally`,
/// `end_call_locally`, ...), one hop: the fallback may
/// live in the delegate, not the closure itself.
fn handler_with_delegates(lib_src: &str, handler: &str) -> String {
    let segment = slice_between(lib_src, handler, "\n    app.on_");
    let mut combined = segment.to_string();
    let mut seen: Vec<String> = Vec::new();
    for token in segment.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if token.is_empty()
            || seen.iter().any(|t| t == token)
            || !(token.contains("locally")
                || token.contains("group")
                || token.contains("toggle")
                || token.contains("end_call"))
        {
            continue;
        }
        seen.push(token.to_string());
        let marker = format!("fn {token}(");
        if lib_src.contains(&marker) {
            combined.push_str(slice_between(lib_src, &marker, "\nfn "));
            combined.push('\n');
        }
    }
    combined
}

#[test]
fn mute_and_camera_handlers_have_group_fallback() {
    let lib_src = source("src/lib.rs");
    for handler in ["app.on_toggle_mute(", "app.on_toggle_camera("] {
        let combined = handler_with_delegates(&lib_src, handler);
        let lower = combined.to_lowercase();
        assert!(
            lower.contains("group")
                || lower.contains("fallback")
                || lower.contains("local_media")
                || lower.contains("toggle_local"),
            "{handler} has no group fallback: it only acts on the 1:1 \
             `state.call`, so the button is dead in a group-only call"
        );
    }
    // End already routes to the group session; keep it so.
    let end = handler_with_delegates(&lib_src, "app.on_end_call(");
    assert!(
        end.contains("end_group_call"),
        "on_end_call must end the group session too"
    );
}
