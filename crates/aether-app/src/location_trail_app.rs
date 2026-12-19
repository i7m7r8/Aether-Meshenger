//! Live-location trails + geofence arrival alerts (innovation).
//!
//! Privacy shape (see `aether_messaging::location_trail`): the
//! trail is built on this device from received updates only,
//! in memory, and dies with the share; the geofence exists
//! only on this device and is never sent to the sharer, so an
//! arrival alert around your home does not disclose your home.
//! Sender-side precision snapping happens in the share handler
//! before encryption.
//!
//! This module owns the EN/BN text, the arrival-alert panel
//! wiring, the alert notification, and the periodic GPS update
//! loop for our own shares (previously a share sent exactly
//! one point and then sat stale until expiry — there was no
//! trail to draw).

use std::sync::Arc;
use std::time::Duration;

use aether_messaging::location::LiveLocationShare;
use aether_messaging::location_trail::{
    Geofence, GeofenceAlert, GeofenceSide, GeofenceTrigger, LocationTrail, TrailMapProjection,
    compass_label, trail_map_projection,
};
use slint::{ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer, SharedString};
use uuid::Uuid;

use crate::{AppState, AppWindow, fan_out_envelope, is_bn, now_millis, open_conversation_id};

/// How often our own GPS share re-fixes and sends an update.
/// Only while a share is live; stopping/expiring ends the loop.
const UPDATE_INTERVAL: Duration = Duration::from_secs(30);
/// Default arrival-alert radius from the panel, metres.
pub(crate) const ARRIVAL_RADIUS_M: f64 = 250.0;

/// Parsed geofence-editor values from the panel.
pub(crate) struct GeofenceEditor {
    /// Place label (never sent to the sharer).
    pub label: String,
    /// Radius in metres (no upper cap).
    pub radius_m: f64,
    /// Arrive / leave / both.
    pub trigger: GeofenceTrigger,
}

/// Parse the editor fields honestly: an empty label falls
/// back to "here", a non-empty custom radius overrides the
/// chip and must parse and meet the core minimum (below
/// 25 m GPS noise makes arrival a coin flip), and an
/// unknown trigger code is refused rather than guessed.
/// Errors are user-facing EN/BN status text.
pub(crate) fn parse_geofence_editor(
    label: &str,
    radius_chip_m: i32,
    radius_custom: &str,
    trigger_code: i32,
    bn: bool,
) -> Result<GeofenceEditor, String> {
    let label = label.trim();
    let label = if label.is_empty() {
        if bn { "এখানে" } else { "here" }.to_string()
    } else {
        label.to_string()
    };
    let radius_m = if radius_custom.trim().is_empty() {
        f64::from(radius_chip_m)
    } else {
        radius_custom.trim().parse::<f64>().map_err(|_| {
            if bn {
                "ব্যাসার্ধ মিটারে সংখ্যা হিসেবে দিন (যেমন 300)".to_string()
            } else {
                "enter the radius as a number of metres (e.g. 300)".to_string()
            }
        })?
    };
    if !radius_m.is_finite() || radius_m < Geofence::MIN_RADIUS_M {
        return Err(if bn {
            format!(
                "ব্যাসার্ধ কমপক্ষে {} মিটার হতে হবে — তার কম হলে GPS নয়েজে ভুল অ্যালার্ট হবে",
                Geofence::MIN_RADIUS_M
            )
        } else {
            format!(
                "radius must be at least {} m — below that GPS noise would false-alert",
                Geofence::MIN_RADIUS_M
            )
        });
    }
    let trigger = match trigger_code {
        0 => GeofenceTrigger::Arrive,
        1 => GeofenceTrigger::Leave,
        2 => GeofenceTrigger::Both,
        _ => {
            return Err(if bn {
                "পৌঁছালে, ছাড়লে, বা দুটোই — একটি বেছে নিন".to_string()
            } else {
                "choose arrive, leave, or both".to_string()
            });
        }
    };
    Ok(GeofenceEditor {
        label,
        radius_m,
        trigger,
    })
}

/// Radius as the user reads it: metres, or km when large.
pub(crate) fn radius_text(radius_m: f64, bn: bool) -> String {
    if radius_m < 1_000.0 {
        if bn {
            format!("{radius_m:.0}মি")
        } else {
            format!("{radius_m:.0} m")
        }
    } else if bn {
        format!("{:.1}কিমি", radius_m / 1_000.0)
    } else {
        format!("{:.1} km", radius_m / 1_000.0)
    }
}

/// Trigger as the user reads it.
pub(crate) fn trigger_text(trigger: GeofenceTrigger, bn: bool) -> &'static str {
    match (trigger, bn) {
        (GeofenceTrigger::Arrive, false) => "arrive",
        (GeofenceTrigger::Arrive, true) => "পৌঁছালে",
        (GeofenceTrigger::Leave, false) => "leave",
        (GeofenceTrigger::Leave, true) => "ছাড়লে",
        (GeofenceTrigger::Both, false) => "arrive + leave",
        (GeofenceTrigger::Both, true) => "পৌঁছালে + ছাড়লে",
    }
}

/// Trail summary line for a live-location row: points,
/// travelled distance, current speed and heading when known.
/// Empty until a second point makes a trail worth describing.
pub(crate) fn trail_text(trail: Option<&LocationTrail>, bn: bool, now: u64) -> String {
    let Some(trail) = trail else {
        return String::new();
    };
    if trail.received() < 2 {
        return if bn {
            "ট্রেইল শুরু হয়েছে — আপডেটের অপেক্ষা".to_string()
        } else {
            "Trail started — waiting for updates".to_string()
        };
    }
    let distance = trail.distance_m();
    let distance_text = if distance < 1_000.0 {
        format!("{distance:.0} m")
    } else {
        format!("{:.1} km", distance / 1_000.0)
    };
    let mut parts = vec![if bn {
        format!("ট্রেইল: {}টি পয়েন্ট · {distance_text}", trail.received())
    } else {
        format!("Trail: {} points · {distance_text}", trail.received())
    }];
    if let Some(speed) = trail.current_speed_mps(now) {
        if speed >= 0.5 {
            parts.push(format!("{:.0} km/h", speed * 3.6));
        }
    }
    if let Some(heading) = trail.heading_deg() {
        parts.push(compass_label(heading, bn).to_string());
    }
    parts.join(" · ")
}

/// Rendered schematic trail map plus its honest caption.
pub(crate) struct TrailMapRender {
    /// The map image (transparent background, both themes).
    pub image: Image,
    /// Caption: schematic/no-tiles honesty + scale bar.
    pub note: String,
}

/// Map raster size. Fixed 2:1 to match the projection
/// aspect, so the scale is uniform on both axes.
const MAP_WIDTH: u32 = 640;
const MAP_HEIGHT: u32 = 320;

type Rgba = (u8, u8, u8, u8);
const GRID: Rgba = (128, 128, 128, 70);
const TRAIL: Rgba = (44, 107, 237, 255); // Signal cobalt
const TRAIL_SOFT: Rgba = (44, 107, 237, 90);
const START: Rgba = (110, 110, 110, 255);
const FENCE: Rgba = (217, 119, 6, 255);
const INK: Rgba = (128, 128, 128, 255);

fn blend(pixels: &mut [u8], x: i32, y: i32, colour: Rgba) {
    if x < 0 || y < 0 || x >= MAP_WIDTH as i32 || y >= MAP_HEIGHT as i32 {
        return;
    }
    let idx = ((y as u32 * MAP_WIDTH + x as u32) * 4) as usize;
    let alpha = u32::from(colour.3);
    for (channel, value) in [colour.0, colour.1, colour.2].into_iter().enumerate() {
        let old = u32::from(pixels[idx + channel]);
        pixels[idx + channel] =
            u8::try_from((u32::from(value) * alpha + old * (255 - alpha)) / 255).unwrap_or(255);
    }
    pixels[idx + 3] = pixels[idx + 3].max(colour.3);
}

fn disc(pixels: &mut [u8], cx: f64, cy: f64, radius: f64, colour: Rgba) {
    let r = radius.ceil() as i32;
    for y in (cy as i32 - r)..=(cy as i32 + r) {
        for x in (cx as i32 - r)..=(cx as i32 + r) {
            if (f64::from(x) - cx).hypot(f64::from(y) - cy) <= radius {
                blend(pixels, x, y, colour);
            }
        }
    }
}

fn ring(pixels: &mut [u8], cx: f64, cy: f64, radius: f64, colour: Rgba, dashed: bool) {
    if radius < 1.0 {
        return;
    }
    // Step finely enough that the ring has no gaps even at
    // fence sizes spanning most of the map.
    let steps = ((radius * std::f64::consts::TAU) as usize).clamp(24, 4_096);
    for step in 0..steps {
        if dashed && (step * 12 / steps) % 2 == 1 {
            continue;
        }
        let angle = step as f64 / steps as f64 * std::f64::consts::TAU;
        disc(
            pixels,
            cx + radius * angle.cos(),
            cy + radius * angle.sin(),
            1.6,
            colour,
        );
    }
}

fn thick_line(pixels: &mut [u8], from: (f64, f64), to: (f64, f64), radius: f64, colour: Rgba) {
    let distance = (to.0 - from.0).hypot(to.1 - from.1);
    let steps = (distance.ceil() as usize).max(1);
    for step in 0..=steps {
        let t = step as f64 / steps as f64;
        disc(
            pixels,
            from.0 + (to.0 - from.0) * t,
            from.1 + (to.1 - from.1) * t,
            radius,
            colour,
        );
    }
}

/// Rasterise the schematic map. Pure pixel work over the
/// core projection: grid, fence circles, accuracy disc,
/// trail polyline, start/current markers, north arrow and
/// scale bar. No tiles exist to draw and none are fetched —
/// the background stays transparent grid, honestly empty
/// where a street map would show roads we do not have.
fn render_rgba(
    trail: &LocationTrail,
    fences: &[aether_messaging::location_trail::GeofenceWatch],
) -> Option<(Vec<u8>, TrailMapProjection)> {
    let aspect = f64::from(MAP_WIDTH) / f64::from(MAP_HEIGHT);
    let map = trail_map_projection(trail, fences, aspect)?;
    let mut pixels = vec![0u8; (MAP_WIDTH * MAP_HEIGHT * 4) as usize];
    let px = |lat: f64, lon: f64| {
        let (x, y) = map.project(lat, lon);
        (x * f64::from(MAP_WIDTH), y * f64::from(MAP_HEIGHT))
    };
    // Grid every 64 px: a schematic, not a street map.
    for x in (0..MAP_WIDTH).step_by(64) {
        thick_line(
            &mut pixels,
            (f64::from(x), 0.0),
            (f64::from(x), f64::from(MAP_HEIGHT)),
            0.6,
            GRID,
        );
    }
    for y in (0..MAP_HEIGHT).step_by(64) {
        thick_line(
            &mut pixels,
            (0.0, f64::from(y)),
            (f64::from(MAP_WIDTH), f64::from(y)),
            0.6,
            GRID,
        );
    }
    // Geofence circles first, under the trail. The fence is
    // receiver-local; drawing it here discloses nothing to
    // the sharer.
    for watch in fences {
        let (cx, cy) = px(watch.fence.lat, watch.fence.lon);
        let radius_px = watch.fence.radius_m / map.width_m * f64::from(MAP_WIDTH);
        ring(&mut pixels, cx, cy, radius_px, FENCE, true);
        disc(&mut pixels, cx, cy, 3.0, FENCE);
    }
    let points = trail.points();
    if let Some(current) = points.last() {
        // Accuracy disc, clipped by the canvas. A manual
        // point's unknown accuracy is not drawn as a fake
        // precise circle.
        if current.accuracy_meters < aether_messaging::MAX_LOCATION_ACCURACY_METERS {
            let (cx, cy) = px(current.lat, current.lon);
            let radius_px = current.accuracy_meters / map.width_m * f64::from(MAP_WIDTH);
            if radius_px > 6.0 {
                disc(&mut pixels, cx, cy, radius_px.min(320.0), TRAIL_SOFT);
            }
        }
    }
    // Trail polyline through every kept point, oldest first.
    for pair in points.windows(2) {
        thick_line(
            &mut pixels,
            px(pair[0].lat, pair[0].lon),
            px(pair[1].lat, pair[1].lon),
            2.6,
            TRAIL,
        );
    }
    for point in points {
        let (x, y) = px(point.lat, point.lon);
        disc(&mut pixels, x, y, 3.2, TRAIL);
    }
    if let Some(first) = points.first() {
        let (x, y) = px(first.lat, first.lon);
        disc(&mut pixels, x, y, 7.0, (255, 255, 255, 255));
        ring(&mut pixels, x, y, 7.0, START, false);
        disc(&mut pixels, x, y, 2.6, START);
    }
    if let Some(current) = points.last() {
        let (x, y) = px(current.lat, current.lon);
        // Heading tick when the trail actually moved.
        if let Some(heading) = trail.heading_deg() {
            let radians = heading.to_radians();
            thick_line(
                &mut pixels,
                (x, y),
                (x + 18.0 * radians.sin(), y - 18.0 * radians.cos()),
                2.2,
                TRAIL,
            );
        }
        disc(&mut pixels, x, y, 9.0, (255, 255, 255, 255));
        disc(&mut pixels, x, y, 6.5, TRAIL);
    }
    // North arrow, top-right: north is always up.
    let (nx, ny) = (f64::from(MAP_WIDTH) - 28.0, 30.0);
    thick_line(&mut pixels, (nx, ny + 14.0), (nx, ny - 12.0), 1.8, INK);
    thick_line(&mut pixels, (nx, ny - 14.0), (nx - 6.0, ny - 2.0), 1.8, INK);
    thick_line(&mut pixels, (nx, ny - 14.0), (nx + 6.0, ny - 2.0), 1.8, INK);
    // Tiny "N" under the arrow (5x7 bitmap, 2 px cells).
    const N_BITMAP: [&str; 7] = [
        "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#",
    ];
    for (row, line) in N_BITMAP.iter().enumerate() {
        for (col, cell) in line.chars().enumerate() {
            if cell == '#' {
                disc(
                    &mut pixels,
                    nx - 5.0 + col as f64 * 2.5,
                    ny + 22.0 + row as f64 * 2.5,
                    1.3,
                    INK,
                );
            }
        }
    }
    // Scale bar, bottom-left, length from the projection.
    let bar_px = map.scale_bar_fraction() * f64::from(MAP_WIDTH);
    let (bx, by) = (16.0, f64::from(MAP_HEIGHT) - 18.0);
    thick_line(&mut pixels, (bx, by), (bx + bar_px, by), 2.4, INK);
    thick_line(&mut pixels, (bx, by - 6.0), (bx, by + 6.0), 2.0, INK);
    thick_line(
        &mut pixels,
        (bx + bar_px, by - 6.0),
        (bx + bar_px, by + 6.0),
        2.0,
        INK,
    );
    Some((pixels, map))
}

/// Build the trail map for a live-location row, or `None`
/// when nothing has been received yet. The caption states
/// the honesty contract in the user's language: schematic,
/// no downloaded tiles, location never sent to a map
/// server, north up, scale bar, start/current markers.
pub(crate) fn trail_map_render(
    trail: Option<&LocationTrail>,
    fences: &[aether_messaging::location_trail::GeofenceWatch],
    bn: bool,
) -> Option<TrailMapRender> {
    let trail = trail?;
    if trail.points().is_empty() && fences.is_empty() {
        return None;
    }
    let (pixels, map) = render_rgba(trail, fences)?;
    let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&pixels, MAP_WIDTH, MAP_HEIGHT);
    let bar = if map.scale_bar_m < 1_000.0 {
        format!("{:.0} m", map.scale_bar_m)
    } else {
        format!("{:.0} km", map.scale_bar_m / 1_000.0)
    };
    let note = if bn {
        format!(
            "স্কিম্যাটিক ট্রেইল — রাস্তার ম্যাপের টাইল ডাউনলোড হয় না, তাই এই লোকেশন কোনো ম্যাপ সার্ভারে যায় না। উত্তর উপরে · স্কেল বার {bar} · ○ শুরু ● এখন"
        )
    } else {
        format!(
            "Schematic trail — no street-map tiles are downloaded, so this location is never sent to a map server. North up · scale bar {bar} · ○ start ● now"
        )
    };
    Some(TrailMapRender {
        image: Image::from_rgba8(buffer),
        note,
    })
}

/// Geofence status line for a row: which fences watch this
/// share and whether the sharer is proven inside/outside.
/// Empty when no fence is set.
pub(crate) fn fence_text(
    watches: &[aether_messaging::location_trail::GeofenceWatch],
    bn: bool,
) -> String {
    if watches.is_empty() {
        return String::new();
    }
    watches
        .iter()
        .map(|watch| {
            let side = match (watch.side(), bn) {
                (GeofenceSide::Inside, false) => "inside",
                (GeofenceSide::Inside, true) => "ভেতরে",
                (GeofenceSide::Outside, false) => "outside",
                (GeofenceSide::Outside, true) => "বাইরে",
                (GeofenceSide::Unknown, false) => "watching",
                (GeofenceSide::Unknown, true) => "নজরে আছে",
            };
            format!(
                "🔔 {} ({side} · {} · {})",
                watch.fence.label,
                radius_text(watch.fence.radius_m, bn),
                trigger_text(watch.fence.trigger, bn)
            )
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// In-app alert line for a confirmed crossing.
pub(crate) fn alert_text(alert: GeofenceAlert, peer_name: &str, label: &str, bn: bool) -> String {
    match (alert, bn) {
        (GeofenceAlert::Arrived, false) => format!("{peer_name} arrived near {label}"),
        (GeofenceAlert::Arrived, true) => format!("{peer_name} {label}-এর কাছে পৌঁছেছেন"),
        (GeofenceAlert::Left, false) => format!("{peer_name} left {label}"),
        (GeofenceAlert::Left, true) => format!("{peer_name} {label} ছেড়েছেন"),
    }
}

/// Fire the local notification for a confirmed crossing,
/// respecting the same suppression rules as messages (toggle,
/// mute, notification profile, blocked). The body stays
/// generic — the fence label is the user's own place name and
/// does not belong on a lock screen.
pub(crate) fn notify_geofence_alert(
    state: &AppState,
    conversation_id: Uuid,
    peer_id: &str,
    alert: GeofenceAlert,
) {
    crate::push::notify_geofence_alert(state, conversation_id, peer_id, alert);
}

/// Wire the arrival-alert panel callbacks: set a fence centred
/// on the coordinates in the location fields (the user's own
/// place, typed or GPS-filled) on every incoming share in the
/// open chat, or clear them. The fence is stored only in the
/// in-memory tracker — nothing is sent to the sharer.
pub(crate) fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_arrival_alert(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let bn = is_bn(&state_clone);
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            app.set_location_status(SharedString::from(if bn {
                "আগে একটি চ্যাট বেছে নিন"
            } else {
                "select a chat first"
            }));
            return;
        };
        let (Ok(lat), Ok(lon)) = (
            app.get_location_lat().trim().parse::<f64>(),
            app.get_location_lon().trim().parse::<f64>(),
        ) else {
            app.set_location_status(SharedString::from(if bn {
                "আগে জায়গাটির স্থানাঙ্ক দিন (বা “আমার লোকেশন” ট্যাপ করুন)"
            } else {
                "enter the place's coordinates first (or tap “Use my location”)"
            }));
            return;
        };
        let editor = match parse_geofence_editor(
            &app.get_geofence_label(),
            app.get_geofence_radius_m(),
            &app.get_geofence_radius_custom(),
            app.get_geofence_trigger(),
            bn,
        ) {
            Ok(editor) => editor,
            Err(message) => {
                app.set_location_status(SharedString::from(message));
                return;
            }
        };
        // Validate the fence itself before touching any
        // share, so a bad centre/radius never clears an
        // existing working alert.
        if let Err(error) = Geofence::new(
            editor.label.clone(),
            lat,
            lon,
            editor.radius_m,
            editor.trigger,
        ) {
            app.set_location_status(SharedString::from(error.to_string()));
            return;
        }
        let now = now_millis();
        let mut armed = 0usize;
        if let Ok(mut tracker) = state_clone.location_tracker.lock() {
            let incoming: Vec<Uuid> = tracker
                .active_for(conversation_id, now)
                .iter()
                .filter(|share| share.peer_id != state_clone.local_peer_id)
                .map(|share| share.share_id)
                .collect();
            for share_id in incoming {
                // One fence per share from the panel: re-arming
                // replaces, it does not stack duplicates.
                tracker.clear_geofences(share_id);
                if let Ok(fence) = Geofence::new(
                    editor.label.clone(),
                    lat,
                    lon,
                    editor.radius_m,
                    editor.trigger,
                ) {
                    tracker.add_geofence(share_id, fence);
                    armed += 1;
                }
            }
        }
        app.set_location_status(SharedString::from(if armed == 0 {
            if bn {
                "এই চ্যাটে এখন কোনো লাইভ লোকেশন শেয়ার নেই — কেউ শেয়ার করলে আবার চেষ্টা করুন। অ্যালার্ট শুধু এই ডিভাইসেই থাকে।"
                    .to_string()
            } else {
                "No live location share in this chat yet — try again once they share. The alert stays on this device only."
                    .to_string()
            }
        } else if bn {
            format!(
                "অ্যালার্ট চালু: {} · {} · {} — শুধু এই ডিভাইসে, শেয়ারকারী জানবেন না।",
                editor.label,
                radius_text(editor.radius_m, true),
                trigger_text(editor.trigger, true)
            )
        } else {
            format!(
                "Alert on: {} · {} · {} — this device only, the sharer is not told.",
                editor.label,
                radius_text(editor.radius_m, false),
                trigger_text(editor.trigger, false)
            )
        }));
        crate::refresh_messages(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_arrival_alerts(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if let Some(conversation_id) = open_conversation_id(&state_clone) {
            if let Ok(mut tracker) = state_clone.location_tracker.lock() {
                let ids: Vec<Uuid> = tracker
                    .active_for(conversation_id, now_millis())
                    .iter()
                    .map(|share| share.share_id)
                    .collect();
                for share_id in ids {
                    tracker.clear_geofences(share_id);
                }
            }
        }
        crate::refresh_messages(&app, &state_clone);
    });
}

/// Periodic update loop for one of our own GPS shares: re-fix
/// every [`UPDATE_INTERVAL`], snap to the share's chosen
/// precision, send the update inside the ratchet envelope, and
/// record it on our own trail. Ends when the share is stopped,
/// expires, or the app process dies — a share never silently
/// outlives its session. A failed fix sends nothing (the last
/// point simply ages; no position is fabricated).
pub(crate) fn spawn_share_updates(
    weak: slint::Weak<AppWindow>,
    state: Arc<AppState>,
    share_id: Uuid,
    conversation_id: Uuid,
) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(UPDATE_INTERVAL);
            let Some(share) = state
                .location_tracker
                .lock()
                .ok()
                .and_then(|tracker| tracker.get(share_id).cloned())
            else {
                return; // stopped
            };
            if share.is_expired(now_millis()) {
                if let Ok(mut tracker) = state.location_tracker.lock() {
                    tracker.stop(share_id);
                }
                return;
            }
            let Ok(fix) = crate::android::request_gps_fix(crate::android::GPS_FIX_TIMEOUT_MILLIS)
            else {
                continue;
            };
            let precision = state
                .location_tracker
                .lock()
                .map(|tracker| tracker.precision(share_id))
                .unwrap_or_default();
            let fix = precision.apply(fix);
            let mut updated: LiveLocationShare = share;
            if updated.update_location_from_fix(fix, now_millis()).is_err() {
                return;
            }
            let Ok((kind, payload)) = updated.to_frame_payload() else {
                return;
            };
            let envelope = aether_messaging::envelope::Envelope::for_custom(
                state.local_peer_id.clone(),
                conversation_id,
                aether_messaging::envelope::CustomFrame {
                    kind,
                    payload_json: payload,
                },
            );
            fan_out_envelope(&state, conversation_id, &envelope);
            if let Ok(mut tracker) = state.location_tracker.lock() {
                tracker.observe(updated, now_millis());
            }
            let state_clone = state.clone();
            let _ = slint::invoke_from_event_loop({
                let weak = weak.clone();
                move || {
                    if let Some(app) = weak.upgrade() {
                        crate::refresh_messages(&app, &state_clone);
                    }
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_messaging::location::LocationSource;
    use aether_messaging::location_trail::TrailPoint;

    #[test]
    fn trail_and_alert_text_en_bn() {
        assert_eq!(trail_text(None, false, 0), "");
        let mut trail = LocationTrail::new();
        let point = |lat: f64, at: u64| TrailPoint {
            lat,
            lon: 90.4125,
            accuracy_meters: 10.0,
            source: LocationSource::Gps,
            at_millis: at,
        };
        trail.record(point(23.8103, 0));
        assert!(trail_text(Some(&trail), false, 0).contains("waiting"));
        trail.record(point(23.8203, 120_000));
        let en = trail_text(Some(&trail), false, 130_000);
        assert!(en.contains("2 points"), "{en}");
        assert!(en.contains("km"), "{en}");
        assert!(en.contains("N"), "{en}");
        let bn = trail_text(Some(&trail), true, 130_000);
        assert!(bn.contains("ট্রেইল"), "{bn}");
        assert_eq!(
            alert_text(GeofenceAlert::Arrived, "Rahim", "Home", false),
            "Rahim arrived near Home"
        );
        assert!(alert_text(GeofenceAlert::Left, "Rahim", "বাসা", true).contains("ছেড়েছেন"));
        assert_eq!(fence_text(&[], false), "");
    }

    #[test]
    fn trail_map_render_is_schematic_and_honest() {
        use aether_messaging::location_trail::{Geofence, GeofenceTrigger, GeofenceWatch};
        let mut trail = LocationTrail::new();
        let point = |lat: f64, lon: f64, at: u64| TrailPoint {
            lat,
            lon,
            accuracy_meters: 10.0,
            source: LocationSource::Gps,
            at_millis: at,
        };
        // Nothing received: no map, no fake empty street grid.
        assert!(trail_map_render(Some(&trail), &[], false).is_none());
        assert!(trail_map_render(None, &[], false).is_none());
        trail.record(point(23.8103, 90.4125, 0));
        trail.record(point(23.8203, 90.4225, 120_000));
        let fence = GeofenceWatch::new(
            Geofence::new(
                "Home".into(),
                23.8103,
                90.4125,
                250.0,
                GeofenceTrigger::Both,
            )
            .unwrap(),
        );
        let (pixels, map) = render_rgba(&trail, &[fence]).unwrap();
        assert_eq!(pixels.len(), (MAP_WIDTH * MAP_HEIGHT * 4) as usize);
        // Trail cobalt and fence amber actually rasterised.
        let has_colour = |want: Rgba| {
            pixels
                .chunks_exact(4)
                .any(|px| px[0] == want.0 && px[1] == want.1 && px[2] == want.2 && px[3] == 255)
        };
        assert!(has_colour(TRAIL), "trail polyline missing");
        assert!(has_colour(FENCE), "fence circle missing");
        assert!(map.scale_bar_m >= 10.0);
        let en = trail_map_render(Some(&trail), &[], false).unwrap();
        assert!(en.note.contains("no street-map tiles"), "{}", en.note);
        assert!(en.note.contains("North up"), "{}", en.note);
        assert!(en.note.contains("scale bar"), "{}", en.note);
        let bn = trail_map_render(Some(&trail), &[], true).unwrap();
        assert!(bn.note.contains("স্কিম্যাটিক"), "{}", bn.note);
        assert!(bn.note.contains("ম্যাপ সার্ভারে"), "{}", bn.note);
    }

    #[test]
    fn geofence_editor_parses_label_radius_trigger() {
        // Defaults preserve the old panel behaviour.
        let editor = parse_geofence_editor("", 250, "", 2, false).unwrap();
        assert_eq!(editor.label, "here");
        assert_eq!(editor.radius_m, ARRIVAL_RADIUS_M);
        assert_eq!(editor.trigger, GeofenceTrigger::Both);
        // Custom label/radius/trigger, custom overrides chip,
        // no upper cap on radius.
        let editor = parse_geofence_editor(" বাসা ", 250, " 50000 ", 0, true).unwrap();
        assert_eq!(editor.label, "বাসা");
        assert_eq!(editor.radius_m, 50_000.0);
        assert_eq!(editor.trigger, GeofenceTrigger::Arrive);
        assert_eq!(
            parse_geofence_editor("Office", 100, "", 1, false)
                .unwrap()
                .trigger,
            GeofenceTrigger::Leave
        );
        // Honest refusals: unparseable, below GPS minimum,
        // unknown trigger — in the user's language.
        assert!(parse_geofence_editor("", 250, "abc", 2, false).is_err());
        let err = parse_geofence_editor("", 250, "10", 2, true).unwrap_err();
        assert!(err.contains("২৫") || err.contains("25"), "{err}");
        assert!(parse_geofence_editor("", 250, "", 9, false).is_err());
        assert_eq!(radius_text(250.0, false), "250 m");
        assert_eq!(radius_text(5_000.0, false), "5.0 km");
        assert_eq!(trigger_text(GeofenceTrigger::Both, true), "পৌঁছালে + ছাড়লে");
    }
}
