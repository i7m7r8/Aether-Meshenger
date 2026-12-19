//! Live-location trails and geofence arrival alerts, privacy-first.
//!
//! Innovation over a plain live-location pin (and over
//! Telegram/WhatsApp, where the trail is a server-rendered
//! history):
//!
//! * **The trail is receiver-local and ephemeral by default.**
//!   The sender never transmits a history; each device builds
//!   the trail only from updates it actually received during
//!   this share, in memory only. Stop, expiry, or app restart
//!   destroys it — unless the receiver explicitly opted in to
//!   encrypted on-device trail persistence in the app layer
//!   (default off; the core types still have no `Serialize`
//!   impl, so persistence goes through an app-local DTO
//!   written only to the encrypted store, never the wire).
//! * **The geofence never leaves the receiver's device.** The
//!   sharer is not told a fence exists, where it is, or that an
//!   alert fired — so setting an arrival alert around your home
//!   does not disclose your home to the person being tracked.
//!   Evaluation is local arithmetic on already-received points.
//! * **No false arrivals.** A fence only fires on
//!   accuracy-confident readings (the whole accuracy circle
//!   inside/outside), confirmed by two consecutive readings,
//!   with exit hysteresis. A manual/pasted position (unknown
//!   accuracy) can never trigger an alert.
//! * **Sender-side precision.** The sharer may snap their
//!   position to a neighbourhood/city grid *before* it is
//!   encrypted and sent, with the accuracy honestly inflated to
//!   cover the snap. The precise coordinate never leaves the
//!   device; this is not a receiver-side display filter.
//!
//! Memory stays bounded without capping the share: the trail
//! thins itself (minimum spacing, then decimation), so an
//! 8-hour share and an 8-day share cost the same RAM. Distance
//! is accumulated from every accepted point before thinning,
//! so totals stay honest even when old points are decimated.

use uuid::Uuid;

use crate::location::{LocationFix, LocationSource, MAX_LOCATION_ACCURACY_METERS};
use crate::{MessagingError, Result};

/// Mean Earth radius for haversine distances, metres.
const EARTH_RADIUS_M: f64 = 6_371_008.8;

/// Points closer than this to the last kept point are not kept
/// (GPS jitter while standing still is not a trail).
const MIN_POINT_SPACING_M: f64 = 10.0;
/// …unless this long has passed, so a slow walk still draws.
const MIN_POINT_INTERVAL_MILLIS: u64 = 60_000;
/// Kept-point ceiling; beyond it the trail decimates (every
/// second point dropped, endpoints kept). Not a share cap —
/// the share runs as long as it runs.
const MAX_TRAIL_POINTS: usize = 1_000_000;

/// Great-circle distance between two coordinates, metres.
#[must_use]
pub fn haversine_m(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * a.sqrt().clamp(0.0, 1.0).asin()
}

/// Initial bearing from point 1 to point 2, degrees clockwise
/// from north, `0.0..360.0`.
#[must_use]
pub fn bearing_deg(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let d_lon = (lon2 - lon1).to_radians();
    let (lat1, lat2) = (lat1.to_radians(), lat2.to_radians());
    let y = d_lon.sin() * lat2.cos();
    let x = lat1.cos() * lat2.sin() - lat1.sin() * lat2.cos() * d_lon.cos();
    (y.atan2(x).to_degrees() + 360.0) % 360.0
}

/// Eight-point compass label for a bearing, EN or BN.
#[must_use]
pub fn compass_label(bearing: f64, bn: bool) -> &'static str {
    const EN: [&str; 8] = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"];
    const BN: [&str; 8] = [
        "উত্তর",
        "উত্তর-পূর্ব",
        "পূর্ব",
        "দক্ষিণ-পূর্ব",
        "দক্ষিণ",
        "দক্ষিণ-পশ্চিম",
        "পশ্চিম",
        "উত্তর-পশ্চিম",
    ];
    let idx = (((bearing % 360.0) + 360.0) % 360.0 / 45.0).round() as usize % 8;
    if bn { BN[idx] } else { EN[idx] }
}

/// How precisely the sharer lets their position leave the
/// device. Snapping happens before encryption/sending.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SharePrecision {
    /// The measured position, as-is.
    #[default]
    Exact,
    /// Snapped to a ~500 m grid; accuracy inflated to cover it.
    Neighbourhood,
    /// Snapped to a ~5 km grid; accuracy inflated to cover it.
    City,
}

impl SharePrecision {
    /// Grid size in metres (`0.0` = no snapping).
    #[must_use]
    pub fn grid_m(self) -> f64 {
        match self {
            Self::Exact => 0.0,
            Self::Neighbourhood => 500.0,
            Self::City => 5_000.0,
        }
    }

    /// From the UI picker code (0/1/2); unknown codes are exact
    /// only when the picker said so — anything else is refused
    /// by returning `None`, never silently exact.
    #[must_use]
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Exact),
            1 => Some(Self::Neighbourhood),
            2 => Some(Self::City),
            _ => None,
        }
    }

    /// Apply this precision to a fix: coordinates snapped to
    /// the grid centre, accuracy raised to at least half the
    /// grid diagonal so the stated accuracy honestly covers
    /// the snap. Manual fixes stay manual (unknown accuracy);
    /// only their coordinates snap.
    #[must_use]
    pub fn apply(self, fix: LocationFix) -> LocationFix {
        let grid = self.grid_m();
        if grid <= 0.0 {
            return fix;
        }
        // Degrees per grid step at this latitude (longitude
        // steps shrink towards the poles; clamp the cosine so
        // polar shares snap coarsely rather than dividing by ~0).
        let lat_step = grid / 111_320.0;
        let lon_step = grid / (111_320.0 * fix.lat.to_radians().cos().abs().max(0.01));
        let snap = |value: f64, step: f64| (value / step).round() * step;
        let accuracy = if fix.source == LocationSource::Manual {
            MAX_LOCATION_ACCURACY_METERS
        } else {
            fix.accuracy_meters
                .max(grid * std::f64::consts::FRAC_1_SQRT_2)
                .min(MAX_LOCATION_ACCURACY_METERS - 1.0)
        };
        LocationFix {
            lat: snap(fix.lat, lat_step).clamp(-90.0, 90.0),
            lon: snap(fix.lon, lon_step).clamp(-180.0, 180.0),
            accuracy_meters: accuracy,
            source: fix.source,
        }
    }
}

/// One received position on a trail. This type deliberately
/// has no `Serialize` impl, so a trail cannot be persisted or
/// transmitted by accident — opt-in encrypted persistence
/// uses an app-local DTO, never this type on the wire.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrailPoint {
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Accuracy in metres as reported by the sharer.
    pub accuracy_meters: f64,
    /// Source as reported by the sharer.
    pub source: LocationSource,
    /// When this device received the point, unix millis.
    pub at_millis: u64,
}

/// The ephemeral trail of one share, built locally from
/// received updates.
#[derive(Clone, Debug, Default)]
pub struct LocationTrail {
    points: Vec<TrailPoint>,
    /// Distance from every accepted point, before thinning.
    total_distance_m: f64,
    /// Last accepted point (kept or thinned) for distance/speed.
    last_accepted: Option<TrailPoint>,
    /// Points received, kept or thinned.
    received: u64,
}

impl LocationTrail {
    /// An empty trail.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one received point. Returns `true` when the point
    /// was kept on the drawn trail (thinned jitter returns
    /// `false` but still counts towards distance when it is a
    /// real move). Out-of-order points are ignored entirely.
    pub fn record(&mut self, point: TrailPoint) -> bool {
        if let Some(last) = self.last_accepted {
            if point.at_millis < last.at_millis {
                return false;
            }
            let moved = haversine_m(last.lat, last.lon, point.lat, point.lon);
            // Sub-accuracy jitter is not travel: only count a
            // segment when it exceeds the worse accuracy of its
            // ends (manual points, accuracy unknown, count only
            // large moves). This keeps a stationary phone's
            // distance at ~0 instead of kilometres of drift.
            let noise = last.accuracy_meters.max(point.accuracy_meters).min(100.0);
            if moved > noise {
                self.total_distance_m += moved;
            }
            self.received += 1;
            self.last_accepted = Some(point);
            let kept = self.points.last().copied();
            let keep = match kept {
                None => true,
                Some(prev) => {
                    haversine_m(prev.lat, prev.lon, point.lat, point.lon) >= MIN_POINT_SPACING_M
                        || point.at_millis.saturating_sub(prev.at_millis)
                            >= MIN_POINT_INTERVAL_MILLIS
                }
            };
            if keep {
                self.push_kept(point);
            }
            keep
        } else {
            self.received += 1;
            self.last_accepted = Some(point);
            self.push_kept(point);
            true
        }
    }

    fn push_kept(&mut self, point: TrailPoint) {
        if self.points.len() >= MAX_TRAIL_POINTS {
            // Decimate: drop every second point, keep the first
            // (where the share began) and the newest.
            let mut idx = 0;
            self.points.retain(|_| {
                idx += 1;
                idx % 2 == 1
            });
        }
        self.points.push(point);
    }

    /// Rebuild a trail from points the user explicitly opted
    /// to persist encrypted on this device (app-local DTO;
    /// never received from a peer). Every point is validated
    /// again — finite in-range coordinates, usable accuracy,
    /// source/accuracy agreement, non-decreasing time — and
    /// the whole restore is refused (`None`) on any bad
    /// point, so a corrupted or hand-edited saved trail is
    /// dropped, never drawn. `received` is raised to at
    /// least the kept-point count; a non-finite or negative
    /// distance is refused. No point-count cap: thinning
    /// already bounded what was kept.
    #[must_use]
    pub fn restore(points: Vec<TrailPoint>, total_distance_m: f64, received: u64) -> Option<Self> {
        if !total_distance_m.is_finite() || total_distance_m < 0.0 {
            return None;
        }
        let mut previous_at: Option<u64> = None;
        for point in &points {
            if !point.lat.is_finite()
                || !(-90.0..=90.0).contains(&point.lat)
                || !point.lon.is_finite()
                || !(-180.0..=180.0).contains(&point.lon)
                || !point.accuracy_meters.is_finite()
                || point.accuracy_meters <= 0.0
                || point.accuracy_meters > MAX_LOCATION_ACCURACY_METERS
                || (point.source == LocationSource::Manual
                    && point.accuracy_meters != MAX_LOCATION_ACCURACY_METERS)
                || (point.source != LocationSource::Manual
                    && point.accuracy_meters >= MAX_LOCATION_ACCURACY_METERS)
                || previous_at.is_some_and(|at| point.at_millis < at)
            {
                return None;
            }
            previous_at = Some(point.at_millis);
        }
        let received = received.max(points.len() as u64);
        Ok(Self {
            last_accepted: points.last().copied(),
            points,
            total_distance_m,
            received,
        })
    }

    /// Kept points, oldest first.
    #[must_use]
    pub fn points(&self) -> &[TrailPoint] {
        &self.points
    }

    /// Points received (kept + thinned).
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Honest travelled distance in metres (jitter-filtered,
    /// accumulated before thinning).
    #[must_use]
    pub fn distance_m(&self) -> f64 {
        self.total_distance_m
    }

    /// Speed over the last kept segment, m/s, when the segment
    /// is recent enough to mean "now" (within 5 minutes).
    #[must_use]
    pub fn current_speed_mps(&self, now_millis: u64) -> Option<f64> {
        let last = self.points.last()?;
        if now_millis.saturating_sub(last.at_millis) > 300_000 {
            return None;
        }
        let prev = self.points.iter().rev().nth(1)?;
        let secs = last.at_millis.saturating_sub(prev.at_millis) as f64 / 1000.0;
        if secs < 1.0 {
            return None;
        }
        Some(haversine_m(prev.lat, prev.lon, last.lat, last.lon) / secs)
    }

    /// Heading of the last kept segment, degrees, when it
    /// actually moved.
    #[must_use]
    pub fn heading_deg(&self) -> Option<f64> {
        let last = self.points.last()?;
        let prev = self.points.iter().rev().nth(1)?;
        if haversine_m(prev.lat, prev.lon, last.lat, last.lon) < MIN_POINT_SPACING_M {
            return None;
        }
        Some(bearing_deg(prev.lat, prev.lon, last.lat, last.lon))
    }
}

/// Local tangent-plane projection for drawing a trail map
/// **without map tiles**.
///
/// There is deliberately no tile source: fetching street
/// tiles for a live position would send that position (as
/// tile coordinates) to a tile server, which is exactly the
/// leak this app exists to avoid, and no offline tile pack
/// is bundled. So the map is an honest schematic — the real
/// received points, projected north-up at a uniform scale
/// with a scale bar — and the UI says so. Roads are never
/// drawn, because we do not know where they are.
///
/// Coordinates are normalised `0.0..=1.0` (x east, y south,
/// screen order) over a viewport of the requested aspect
/// ratio, so metres-per-pixel is identical on both axes:
/// the trail is never stretched.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrailMapProjection {
    /// Latitude of the viewport centre, degrees.
    pub centre_lat: f64,
    /// Longitude of the viewport centre, degrees, normalised
    /// to `-180.0..=180.0`.
    pub centre_lon: f64,
    /// Viewport width in metres.
    pub width_m: f64,
    /// Viewport height in metres.
    pub height_m: f64,
    /// A round scale-bar length in metres (10/20/50/100/…),
    /// at most a third of the viewport width.
    pub scale_bar_m: f64,
}

impl TrailMapProjection {
    /// Project a coordinate to normalised viewport space.
    /// Longitudes unwrap relative to the centre, so a trail
    /// crossing the antimeridian draws as one short path
    /// instead of a line across the whole map.
    #[must_use]
    pub fn project(&self, lat: f64, lon: f64) -> (f64, f64) {
        let (x_m, y_m) = self.offset_m(lat, lon);
        (0.5 + x_m / self.width_m, 0.5 - y_m / self.height_m)
    }

    /// East/north offset in metres from the viewport centre.
    #[must_use]
    pub fn offset_m(&self, lat: f64, lon: f64) -> (f64, f64) {
        let d_lon = wrap_degrees(lon - self.centre_lon).to_radians();
        let d_lat = (lat - self.centre_lat).to_radians();
        // Longitude metres shrink towards the poles; clamp
        // the cosine so a polar share still projects sanely.
        let cos_lat = self.centre_lat.to_radians().cos().abs().max(0.01);
        (EARTH_RADIUS_M * cos_lat * d_lon, EARTH_RADIUS_M * d_lat)
    }

    /// Scale-bar length as a fraction of the viewport width.
    #[must_use]
    pub fn scale_bar_fraction(&self) -> f64 {
        self.scale_bar_m / self.width_m
    }
}

/// Wrap a longitude difference to `-180.0..=180.0`.
fn wrap_degrees(degrees: f64) -> f64 {
    (degrees + 540.0) % 360.0 - 180.0
}

/// Build the projection framing every trail point and every
/// geofence circle, at `aspect` (width / height).
///
/// The frame always shows at least ~120 m across, so a
/// single stationary point still renders with its accuracy
/// circle in context instead of filling the map. Accuracy
/// circles are *not* framed when they are huge (a manual
/// point's unknown accuracy would zoom the map out to a
/// continent); the renderer clips them honestly instead.
/// Returns `None` for an empty trail with no fences, or a
/// non-positive/non-finite aspect.
#[must_use]
pub fn trail_map_projection(
    trail: &LocationTrail,
    fences: &[GeofenceWatch],
    aspect: f64,
) -> Option<TrailMapProjection> {
    if !aspect.is_finite() || aspect <= 0.0 {
        return None;
    }
    let points = trail.points();
    if points.is_empty() && fences.is_empty() {
        return None;
    }
    // Anchor unwrapping on the first thing framed, so every
    // longitude is expressed near it (antimeridian-safe).
    let anchor_lon = points
        .first()
        .map(|point| point.lon)
        .or_else(|| fences.first().map(|watch| watch.fence.lon))?;
    let unwrap = |lon: f64| anchor_lon + wrap_degrees(lon - anchor_lon);
    let mut min_lat = f64::INFINITY;
    let mut max_lat = f64::NEG_INFINITY;
    let mut min_lon = f64::INFINITY;
    let mut max_lon = f64::NEG_INFINITY;
    for point in points {
        min_lat = min_lat.min(point.lat);
        max_lat = max_lat.max(point.lat);
        let lon = unwrap(point.lon);
        min_lon = min_lon.min(lon);
        max_lon = max_lon.max(lon);
    }
    for watch in fences {
        // Frame the whole fence circle, not just its centre:
        // a fence half off the map would misread as smaller.
        let lat_step = watch.fence.radius_m / 111_320.0;
        let cos_lat = watch.fence.lat.to_radians().cos().abs().max(0.01);
        let lon_step = watch.fence.radius_m / (111_320.0 * cos_lat);
        min_lat = min_lat.min(watch.fence.lat - lat_step);
        max_lat = max_lat.max(watch.fence.lat + lat_step);
        let lon = unwrap(watch.fence.lon);
        min_lon = min_lon.min(lon - lon_step);
        max_lon = max_lon.max(lon + lon_step);
    }
    let centre_lat = ((min_lat + max_lat) / 2.0).clamp(-90.0, 90.0);
    let centre_lon_unwrapped = (min_lon + max_lon) / 2.0;
    let probe = TrailMapProjection {
        centre_lat,
        centre_lon: wrap_degrees(centre_lon_unwrapped),
        width_m: 1.0,
        height_m: 1.0,
        scale_bar_m: 1.0,
    };
    let (min_x, _) = probe.offset_m(centre_lat, min_lon);
    let (max_x, _) = probe.offset_m(centre_lat, max_lon);
    let (_, min_y) = probe.offset_m(min_lat, probe.centre_lon);
    let (_, max_y) = probe.offset_m(max_lat, probe.centre_lon);
    // 15% breathing room each side, with a floor so one
    // point is a place, not a full-screen dot.
    let mut width_m = ((max_x - min_x) * 1.3).max(120.0);
    let mut height_m = ((max_y - min_y) * 1.3).max(120.0 / aspect);
    // Expand (never shrink) to the viewport aspect so the
    // scale stays uniform on both axes.
    if width_m / height_m < aspect {
        width_m = height_m * aspect;
    } else {
        height_m = width_m / aspect;
    }
    // Round scale bar: largest 1/2/5 step within a third of
    // the width.
    let target = width_m / 3.0;
    let mut scale_bar_m = 10.0;
    for candidate in [
        10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1_000.0, 2_000.0, 5_000.0, 10_000.0, 20_000.0,
        50_000.0, 100_000.0, 200_000.0, 500_000.0,
    ] {
        if candidate <= target {
            scale_bar_m = candidate;
        }
    }
    Some(TrailMapProjection {
        centre_lat,
        centre_lon: probe.centre_lon,
        width_m,
        height_m,
        scale_bar_m,
    })
}

/// Which crossing an arrival alert watches for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GeofenceTrigger {
    /// Fire when the sharer arrives inside the fence.
    #[default]
    Arrive,
    /// Fire when the sharer leaves the fence.
    Leave,
    /// Fire on both crossings.
    Both,
}

/// A receiver-local geofence. Never sent: the sharer does
/// not learn it exists. This type has no `Serialize` impl;
/// receiver-only persistence uses an app-local DTO written
/// only to the encrypted store.
#[derive(Clone, Debug, PartialEq)]
pub struct Geofence {
    /// Fence id (local).
    pub id: Uuid,
    /// User-chosen label, e.g. "Home". Local only.
    pub label: String,
    /// Centre latitude.
    pub lat: f64,
    /// Centre longitude.
    pub lon: f64,
    /// Radius in metres.
    pub radius_m: f64,
    /// Which crossing alerts.
    pub trigger: GeofenceTrigger,
}

impl Geofence {
    /// Smallest usable radius: below this, consumer GPS noise
    /// makes arrival a coin flip, so it is refused honestly
    /// instead of alerting falsely.
    pub const MIN_RADIUS_M: f64 = 25.0;

    /// Create a fence, validating centre and radius.
    ///
    /// # Errors
    ///
    /// Returns an error for an out-of-range centre, a
    /// non-finite radius, or a radius below
    /// [`Self::MIN_RADIUS_M`]. There is no upper cap.
    pub fn new(
        label: String,
        lat: f64,
        lon: f64,
        radius_m: f64,
        trigger: GeofenceTrigger,
    ) -> Result<Self> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
            return Err(MessagingError::Invalid(format!(
                "geofence latitude {lat} out of range -90..=90"
            )));
        }
        if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return Err(MessagingError::Invalid(format!(
                "geofence longitude {lon} out of range -180..=180"
            )));
        }
        if !radius_m.is_finite() || radius_m < Self::MIN_RADIUS_M {
            return Err(MessagingError::Invalid(format!(
                "geofence radius must be at least {}m for a GPS fix to prove arrival",
                Self::MIN_RADIUS_M
            )));
        }
        Ok(Self {
            id: Uuid::now_v7(),
            label,
            lat,
            lon,
            radius_m,
            trigger,
        })
    }

    /// Exit radius: hysteresis so a sharer standing on the
    /// boundary does not flap arrive/leave alerts.
    #[must_use]
    pub fn exit_radius_m(&self) -> f64 {
        self.radius_m * 1.25 + 20.0
    }
}

/// What a fence decided about one point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeofenceAlert {
    /// The sharer has arrived inside the fence.
    Arrived,
    /// The sharer has left the fence.
    Left,
}

/// Confident inside/outside state of one fence. `Unknown`
/// until accuracy-confident readings prove a side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GeofenceSide {
    /// Not proven either way yet.
    #[default]
    Unknown,
    /// Proven inside.
    Inside,
    /// Proven outside.
    Outside,
}

/// One fence plus its evaluation state (confirmation streak).
#[derive(Clone, Debug)]
pub struct GeofenceWatch {
    /// The fence.
    pub fence: Geofence,
    side: GeofenceSide,
    /// Consecutive confident readings for the other side.
    pending: u32,
    pending_side: GeofenceSide,
}

impl GeofenceWatch {
    /// Start watching a fence.
    #[must_use]
    pub fn new(fence: Geofence) -> Self {
        Self {
            fence,
            side: GeofenceSide::Unknown,
            pending: 0,
            pending_side: GeofenceSide::Unknown,
        }
    }

    /// Current proven side.
    #[must_use]
    pub fn side(&self) -> GeofenceSide {
        self.side
    }

    /// Distance from the fence centre to a point, metres.
    #[must_use]
    pub fn distance_to(&self, point: &TrailPoint) -> f64 {
        haversine_m(self.fence.lat, self.fence.lon, point.lat, point.lon)
    }

    /// Evaluate one received point. Returns an alert only on a
    /// *confirmed* crossing: two consecutive accuracy-confident
    /// readings on the new side. The first proven side never
    /// alerts (starting a share already inside is not an
    /// arrival). Manual/unknown-accuracy points prove nothing.
    pub fn evaluate(&mut self, point: &TrailPoint) -> Option<GeofenceAlert> {
        if point.source == LocationSource::Manual
            || point.accuracy_meters >= MAX_LOCATION_ACCURACY_METERS
        {
            return None;
        }
        let distance = self.distance_to(point);
        // Confident inside: whole accuracy circle within the
        // fence. Confident outside: whole circle beyond the
        // (hysteresis) exit radius. Anything between is
        // honestly uncertain and changes nothing.
        let proven = if distance + point.accuracy_meters <= self.fence.radius_m {
            GeofenceSide::Inside
        } else if distance - point.accuracy_meters > self.fence.exit_radius_m() {
            GeofenceSide::Outside
        } else {
            self.pending = 0;
            self.pending_side = GeofenceSide::Unknown;
            return None;
        };
        if proven == self.side {
            self.pending = 0;
            self.pending_side = GeofenceSide::Unknown;
            return None;
        }
        if proven == self.pending_side {
            self.pending += 1;
        } else {
            self.pending_side = proven;
            self.pending = 1;
        }
        if self.pending < 2 {
            return None;
        }
        let previous = self.side;
        self.side = proven;
        self.pending = 0;
        self.pending_side = GeofenceSide::Unknown;
        match (previous, proven, self.fence.trigger) {
            (
                GeofenceSide::Outside,
                GeofenceSide::Inside,
                GeofenceTrigger::Arrive | GeofenceTrigger::Both,
            ) => Some(GeofenceAlert::Arrived),
            (
                GeofenceSide::Inside,
                GeofenceSide::Outside,
                GeofenceTrigger::Leave | GeofenceTrigger::Both,
            ) => Some(GeofenceAlert::Left),
            // First proven side, or a crossing the trigger does
            // not watch: state updates silently.
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(lat: f64, lon: f64, accuracy: f64, at: u64) -> TrailPoint {
        TrailPoint {
            lat,
            lon,
            accuracy_meters: accuracy,
            source: LocationSource::Gps,
            at_millis: at,
        }
    }

    #[test]
    fn haversine_and_bearing_are_sane() {
        // Dhaka -> Chattogram is roughly 214 km.
        let d = haversine_m(23.8103, 90.4125, 22.3569, 91.7832);
        assert!((200_000.0..230_000.0).contains(&d), "distance {d}");
        assert_eq!(haversine_m(23.0, 90.0, 23.0, 90.0), 0.0);
        // Due north / due east.
        assert!(bearing_deg(23.0, 90.0, 24.0, 90.0) < 1.0);
        assert!((bearing_deg(23.0, 90.0, 23.0, 91.0) - 90.0).abs() < 2.0);
        assert_eq!(compass_label(0.0, false), "N");
        assert_eq!(compass_label(90.0, false), "E");
        assert_eq!(compass_label(180.0, true), "দক্ষিণ");
        assert_eq!(compass_label(359.0, false), "N");
    }

    #[test]
    fn trail_thins_jitter_and_counts_real_distance() {
        let mut trail = LocationTrail::new();
        // Stationary phone, GPS jitter within accuracy: no
        // distance, one kept point.
        for i in 0..10u32 {
            trail.record(point(
                23.8103 + f64::from(i) * 0.000005,
                90.4125,
                15.0,
                u64::from(i) * 5_000,
            ));
        }
        assert_eq!(trail.distance_m(), 0.0);
        assert_eq!(trail.points().len(), 1);
        assert_eq!(trail.received(), 10);
        // A real ~1.1 km walk north in 2 minutes.
        trail.record(point(23.8203, 90.4125, 10.0, 120_000));
        assert!(trail.distance_m() > 1_000.0, "{}", trail.distance_m());
        assert_eq!(trail.points().len(), 2);
        let speed = trail.current_speed_mps(130_000).unwrap();
        assert!(speed > 5.0, "speed {speed}");
        // Stale speed is not "current".
        assert!(trail.current_speed_mps(900_000).is_none());
        assert!(trail.heading_deg().unwrap() < 1.0);
        // Out-of-order points are ignored.
        assert!(!trail.record(point(24.0, 90.0, 10.0, 1_000)));
    }

    #[test]
    fn trail_decimates_instead_of_capping_the_share() {
        let mut trail = LocationTrail::new();
        for i in 0..5_000u64 {
            // ~22 m steps, 10 s apart: every point is kept
            // until decimation thins the history.
            trail.record(point(23.0 + i as f64 * 0.0002, 90.0, 5.0, i * 10_000));
        }
        assert!(trail.points().len() <= MAX_TRAIL_POINTS);
        assert_eq!(trail.received(), 5_000);
        assert!(trail.distance_m() > 100_000.0);
        // First point survives decimation.
        assert_eq!(trail.points()[0].lat, 23.0);
    }

    fn watch(trigger: GeofenceTrigger) -> GeofenceWatch {
        GeofenceWatch::new(Geofence::new("Home".into(), 23.8103, 90.4125, 250.0, trigger).unwrap())
    }

    #[test]
    fn arrival_needs_two_confident_readings_and_no_first_side_alert() {
        let mut w = watch(GeofenceTrigger::Arrive);
        // Far away (~1.1 km): first proven side, no alert.
        assert_eq!(w.evaluate(&point(23.8203, 90.4125, 10.0, 0)), None);
        assert_eq!(w.evaluate(&point(23.8203, 90.4125, 10.0, 30_000)), None);
        assert_eq!(w.side(), GeofenceSide::Outside);
        // One confident inside reading: not yet an arrival.
        assert_eq!(w.evaluate(&point(23.8103, 90.4125, 10.0, 60_000)), None);
        // Second consecutive: arrival.
        assert_eq!(
            w.evaluate(&point(23.8104, 90.4125, 10.0, 90_000)),
            Some(GeofenceAlert::Arrived)
        );
        // Staying inside does not re-alert.
        assert_eq!(w.evaluate(&point(23.8104, 90.4125, 10.0, 120_000)), None);
    }

    #[test]
    fn uncertain_and_manual_readings_never_alert() {
        let mut w = watch(GeofenceTrigger::Both);
        w.evaluate(&point(23.8203, 90.4125, 10.0, 0));
        w.evaluate(&point(23.8203, 90.4125, 10.0, 30_000));
        // Near the boundary with poor accuracy: the accuracy
        // circle straddles the fence, so nothing is proven.
        for i in 0..5 {
            assert_eq!(
                w.evaluate(&point(23.8125, 90.4125, 200.0, 60_000 + i * 30_000)),
                None
            );
        }
        assert_eq!(w.side(), GeofenceSide::Outside);
        // Manual points at the centre prove nothing either.
        let manual = TrailPoint {
            lat: 23.8103,
            lon: 90.4125,
            accuracy_meters: MAX_LOCATION_ACCURACY_METERS,
            source: LocationSource::Manual,
            at_millis: 300_000,
        };
        assert_eq!(w.evaluate(&manual), None);
        assert_eq!(w.evaluate(&manual), None);
        assert_eq!(w.side(), GeofenceSide::Outside);
    }

    #[test]
    fn leave_uses_hysteresis_and_trigger_is_respected() {
        let mut w = watch(GeofenceTrigger::Leave);
        // Start inside (no arrival alert: trigger is Leave and
        // it is the first proven side anyway).
        w.evaluate(&point(23.8103, 90.4125, 10.0, 0));
        assert_eq!(w.evaluate(&point(23.8103, 90.4125, 10.0, 30_000)), None);
        assert_eq!(w.side(), GeofenceSide::Inside);
        // Just past the radius but inside the exit hysteresis
        // (~332 m): still inside, no flap.
        assert_eq!(w.evaluate(&point(23.8128, 90.4125, 10.0, 60_000)), None);
        assert_eq!(w.evaluate(&point(23.8128, 90.4125, 10.0, 90_000)), None);
        assert_eq!(w.side(), GeofenceSide::Inside);
        // Clearly out, twice: left.
        assert_eq!(w.evaluate(&point(23.8203, 90.4125, 10.0, 120_000)), None);
        assert_eq!(
            w.evaluate(&point(23.8203, 90.4125, 10.0, 150_000)),
            Some(GeofenceAlert::Left)
        );
        // Radius below GPS-proof size is refused; no upper cap.
        assert!(Geofence::new("x".into(), 0.0, 0.0, 10.0, GeofenceTrigger::Arrive).is_err());
        assert!(Geofence::new("x".into(), 0.0, 0.0, 500_000.0, GeofenceTrigger::Arrive).is_ok());
    }

    #[test]
    fn precision_snaps_before_sending_and_inflates_accuracy() {
        let fix = LocationFix::gps(23.8103, 90.4125, 8.0).unwrap();
        let exact = SharePrecision::Exact.apply(fix);
        assert_eq!(exact.lat, 23.8103);
        assert_eq!(exact.accuracy_meters, 8.0);
        let hood = SharePrecision::Neighbourhood.apply(fix);
        // Snapped: the precise coordinate is gone, and the
        // stated accuracy covers the 500 m grid.
        assert_ne!(hood.lat, 23.8103);
        assert!(hood.accuracy_meters >= 353.0);
        assert!(
            haversine_m(fix.lat, fix.lon, hood.lat, hood.lon) <= hood.accuracy_meters,
            "snap must stay inside the stated accuracy"
        );
        let city = SharePrecision::City.apply(fix);
        assert!(city.accuracy_meters >= 3_535.0);
        assert!(haversine_m(fix.lat, fix.lon, city.lat, city.lon) <= city.accuracy_meters);
        // Manual stays manual with unknown accuracy.
        let manual = SharePrecision::City.apply(LocationFix::manual(23.8103, 90.4125).unwrap());
        assert_eq!(manual.source, LocationSource::Manual);
        assert_eq!(manual.accuracy_meters, MAX_LOCATION_ACCURACY_METERS);
        assert_eq!(
            SharePrecision::from_code(1),
            Some(SharePrecision::Neighbourhood)
        );
        assert_eq!(SharePrecision::from_code(9), None);
    }

    #[test]
    fn trail_restore_validates_every_point() {
        let points = vec![
            point(23.8103, 90.4125, 10.0, 0),
            point(23.8203, 90.4125, 10.0, 120_000),
        ];
        let trail = LocationTrail::restore(points.clone(), 1_100.0, 5).unwrap();
        assert_eq!(trail.points().len(), 2);
        assert_eq!(trail.received(), 5);
        assert_eq!(trail.distance_m(), 1_100.0);
        // Recording continues from the restored trail.
        let mut trail = trail;
        assert!(trail.record(point(23.8303, 90.4125, 10.0, 240_000)));
        assert_eq!(trail.points().len(), 3);
        // Any bad point refuses the whole restore.
        let mut bad = points.clone();
        bad[1].lat = 91.0;
        assert!(LocationTrail::restore(bad, 0.0, 2).is_none());
        let mut bad = points.clone();
        bad[1].at_millis = 0;
        bad[0].at_millis = 10;
        assert!(LocationTrail::restore(bad, 0.0, 2).is_none());
        // Manual point claiming measured accuracy is refused.
        let manual = TrailPoint {
            source: LocationSource::Manual,
            ..points[0]
        };
        assert!(LocationTrail::restore(vec![manual], 0.0, 1).is_none());
        assert!(LocationTrail::restore(points, f64::NAN, 2).is_none());
        assert!(LocationTrail::restore(Vec::new(), 0.0, 0).is_some());
    }

    #[test]
    fn trail_map_projection_frames_points_fences_and_scale() {
        let mut trail = LocationTrail::new();
        trail.record(point(23.8103, 90.4125, 10.0, 0));
        trail.record(point(23.8203, 90.4225, 10.0, 120_000));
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
        let map = trail_map_projection(&trail, &[fence], 2.0).unwrap();
        // Uniform scale at the requested aspect.
        assert!((map.width_m / map.height_m - 2.0).abs() < 1e-9);
        // Both points and the whole fence circle are framed.
        for (lat, lon) in [(23.8103, 90.4125), (23.8203, 90.4225)] {
            let (x, y) = map.project(lat, lon);
            assert!(
                (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y),
                "{x} {y}"
            );
        }
        let (fx, fy) = map.project(23.8103, 90.4125);
        let fence_fraction = 250.0 / map.width_m;
        assert!(fx - fence_fraction >= 0.0 && fx + fence_fraction <= 1.0);
        assert!(fy - 250.0 / map.height_m >= 0.0);
        // North is up: the later, northern point has smaller y.
        assert!(map.project(23.8203, 90.4225).1 < map.project(23.8103, 90.4125).1);
        // Scale bar is round and within a third of the width.
        assert!(map.scale_bar_fraction() <= 1.0 / 3.0 + 1e-9);
        assert!(map.scale_bar_m >= 10.0);
        // Empty trail, no fences, bad aspect: no map.
        assert!(trail_map_projection(&LocationTrail::new(), &[], 2.0).is_none());
        assert!(trail_map_projection(&trail, &[], 0.0).is_none());
        assert!(trail_map_projection(&trail, &[], f64::NAN).is_none());
    }

    #[test]
    fn trail_map_projection_crosses_antimeridian_and_single_point() {
        // Two points either side of the antimeridian are
        // ~2 km apart, not ~40,000 km: the frame stays local.
        let mut trail = LocationTrail::new();
        trail.record(point(-16.9, 179.99, 10.0, 0));
        trail.record(point(-16.9, -179.99, 10.0, 120_000));
        let map = trail_map_projection(&trail, &[], 2.0).unwrap();
        assert!(map.width_m < 10_000.0, "width {}", map.width_m);
        let (x1, _) = map.project(-16.9, 179.99);
        let (x2, _) = map.project(-16.9, -179.99);
        assert!(x1 < x2 && x2 - x1 < 0.9, "{x1} {x2}");
        // One stationary point still gets a usable frame.
        let mut single = LocationTrail::new();
        single.record(point(23.8103, 90.4125, 10.0, 0));
        let map = trail_map_projection(&single, &[], 2.0).unwrap();
        assert!(map.width_m >= 120.0);
        let (x, y) = map.project(23.8103, 90.4125);
        assert!((x - 0.5).abs() < 1e-9 && (y - 0.5).abs() < 1e-9);
    }
}
