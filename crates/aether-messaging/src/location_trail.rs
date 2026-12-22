//! Live-location trails and geofence arrival alerts, privacy-first.
//!
//! Innovation over a plain live-location pin (and over
//! Telegram/`WhatsApp`, where the trail is a server-rendered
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
//! * **GPX import is local and honest.** A picked file is
//!   parsed on-device by a bounded, entity-refusing
//!   tokenizer; imported points carry unknown accuracy,
//!   so they can never fire a geofence, and nothing is
//!   uploaded anywhere.
//! * **GPX export is explicit and private by default.**
//!   Area-snapped coordinates, no timestamps, trimmed ends;
//!   exact/times are opt-in, and identifiers, geofences,
//!   accuracy and source never enter the file.
//! * **Elevation profile, honestly sourced.** Heights come
//!   only from GPS altitude on the fix or a GPX `<ele>` on
//!   import; unknown is `None`, never 0 m, gain/loss uses a
//!   3 m hysteresis against vertical jitter, and snapped
//!   precision drops elevation sender-side (height can name
//!   a floor). No DEM/tile lookup ever fills a gap — that
//!   would send the position to a server.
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

use crate::location::{
    LocationFix, LocationSource, MAX_LOCATION_ACCURACY_METERS, valid_elevation_m,
};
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
pub fn haversine_m(from_lat: f64, from_lon: f64, to_lat: f64, to_lon: f64) -> f64 {
    let d_lat = (to_lat - from_lat).to_radians();
    let d_lon = (to_lon - from_lon).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + from_lat.to_radians().cos() * to_lat.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * a.sqrt().clamp(0.0, 1.0).asin()
}

/// Initial bearing from point 1 to point 2, degrees clockwise
/// from north, `0.0..360.0`.
#[must_use]
pub fn bearing_deg(from_lat: f64, from_lon: f64, to_lat: f64, to_lon: f64) -> f64 {
    let d_lon = (to_lon - from_lon).to_radians();
    let (from_lat, to_lat) = (from_lat.to_radians(), to_lat.to_radians());
    let y = d_lon.sin() * to_lat.cos();
    let x = from_lat.cos() * to_lat.sin() - from_lat.sin() * to_lat.cos() * d_lon.cos();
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
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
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
    /// the grid centre, accuracy raised by half the grid
    /// diagonal so the stated accuracy honestly covers the
    /// snap. The snap offset and the fix's own error add
    /// (triangle inequality: the true position can be a full
    /// accuracy radius beyond the measured point, away from
    /// the grid centre), so this is a sum, not a max — a max
    /// understated the radius by up to the fix accuracy.
    /// Manual fixes stay manual (unknown accuracy); only
    /// their coordinates snap.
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
            (fix.accuracy_meters + grid * std::f64::consts::FRAC_1_SQRT_2)
                .min(MAX_LOCATION_ACCURACY_METERS - 1.0)
        };
        LocationFix {
            lat: snap(fix.lat, lat_step).clamp(-90.0, 90.0),
            lon: snap(fix.lon, lon_step).clamp(-180.0, 180.0),
            accuracy_meters: accuracy,
            source: fix.source,
            // Snapped precision drops elevation too: height
            // can name a floor or a hillside house even when
            // the horizontal position is a neighbourhood.
            elevation_m: None,
            // The measurement time survives snapping: the
            // share itself is live, so its age is not a
            // location leak beyond what sending it states.
            fix_millis: fix.fix_millis,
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
    /// Elevation in metres above sea level when the point
    /// carried one (GPS altitude, or a GPX `<ele>` on
    /// import). `None` is unknown, never 0 m.
    pub elevation_m: Option<f64>,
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
                    && point.accuracy_meters.to_bits() != MAX_LOCATION_ACCURACY_METERS.to_bits())
                || (point.source != LocationSource::Manual
                    && point.accuracy_meters >= MAX_LOCATION_ACCURACY_METERS)
                || point.elevation_m.is_some_and(|e| !valid_elevation_m(e))
                || previous_at.is_some_and(|at| point.at_millis < at)
            {
                return None;
            }
            previous_at = Some(point.at_millis);
        }
        let received = received.max(points.len() as u64);
        Some(Self {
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
        #[expect(clippy::cast_precision_loss)]
        let secs = last.at_millis.saturating_sub(prev.at_millis) as f64 / 1000.0;
        if secs < 1.0 {
            return None;
        }
        let moved = haversine_m(prev.lat, prev.lon, last.lat, last.lon);
        // A segment inside the two fixes' combined accuracy
        // is jitter, not speed: reporting it invents motion
        // for a stationary phone.
        if moved <= prev.accuracy_meters + last.accuracy_meters {
            return None;
        }
        Some(moved / secs)
    }

    /// Heading of the last kept segment, degrees, when it
    /// actually moved.
    #[must_use]
    pub fn heading_deg(&self) -> Option<f64> {
        let last = self.points.last()?;
        let prev = self.points.iter().rev().nth(1)?;
        // Heading needs movement beyond the fixes' combined
        // accuracy, not just the thinning spacing: two
        // ±50 m fixes 15 m apart point anywhere.
        let moved = haversine_m(prev.lat, prev.lon, last.lat, last.lon);
        if moved < MIN_POINT_SPACING_M || moved <= prev.accuracy_meters + last.accuracy_meters {
            return None;
        }
        Some(bearing_deg(prev.lat, prev.lon, last.lat, last.lon))
    }
}

/// Privacy choices for an explicit GPX trail export.
///
/// Exporting is the one deliberate way a trail leaves the
/// encrypted store / process memory as a plaintext file, so
/// the defaults are the private ones — area-snapped
/// coordinates, no timestamps, and both ends trimmed — and
/// exact coordinates or times require an explicit opt-in.
/// The file itself contains no peer/conversation/share
/// identifier, no geofence (fences never export), no
/// accuracy/source, and no export-time metadata.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GpxExportOptions {
    /// Coordinate precision written to the file. Snapping
    /// uses the same grids as sender-side share precision.
    pub precision: SharePrecision,
    /// Write each point's received time (UTC, second
    /// precision). Off by default: times reveal routine.
    pub include_timestamps: bool,
    /// Omit every point within this distance of either
    /// original endpoint, so home/work ends can be cut.
    /// `0.0` keeps the ends. No upper cap; trimming away
    /// the whole trail is an honest error, never an empty
    /// file presented as success.
    pub trim_ends_m: f64,
}

impl Default for GpxExportOptions {
    fn default() -> Self {
        Self {
            precision: SharePrecision::Neighbourhood,
            include_timestamps: false,
            trim_ends_m: 250.0,
        }
    }
}

/// What a GPX export wrote, for an honest status line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpxExportStats {
    /// Track points written.
    pub points_written: usize,
    /// Kept trail points omitted by endpoint trimming or
    /// snapped-duplicate removal.
    pub points_omitted: usize,
    /// Track segments written (split on >5 minute gaps, so
    /// the file never implies travel across a silence).
    pub segments: usize,
}

/// Why a GPX export was refused. Messages never carry
/// coordinates.
#[derive(Debug)]
pub enum GpxExportError {
    /// The trail has no points.
    Empty,
    /// Privacy trimming omitted every point.
    TrimmedAway,
    /// Invalid options (e.g. a negative/non-finite trim).
    InvalidOptions,
    /// A trail point failed validation.
    InvalidPoint,
    /// Writing the file failed.
    Io(std::io::Error),
}

impl std::fmt::Display for GpxExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "the trail has no points to export"),
            Self::TrimmedAway => write!(
                f,
                "endpoint trimming removed every point; choose a smaller trim"
            ),
            Self::InvalidOptions => write!(f, "invalid GPX export options"),
            Self::InvalidPoint => write!(f, "the trail contains an invalid point"),
            Self::Io(error) => write!(f, "could not write the GPX file: {error}"),
        }
    }
}

impl std::error::Error for GpxExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for GpxExportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Gap after which a new GPX track segment starts.
const GPX_SEGMENT_GAP_MILLIS: u64 = 300_000;

/// RFC 3339 UTC timestamp for unix millis, second
/// precision (sub-second receipt timing is not exported).
/// `None` outside the four-digit-year GPX date range.
fn gpx_timestamp(at_millis: u64) -> Option<String> {
    let secs = at_millis / 1_000;
    let days = i64::try_from(secs / 86_400).ok()?;
    let day_secs = secs % 86_400;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_secs / 3_600,
        (day_secs % 3_600) / 60,
        day_secs % 60
    ))
}

/// Stream a trail as GPX 1.1 under `options`.
///
/// Privacy contract: only coordinates (at the chosen
/// precision) and, when opted in, second-precision times
/// are written. No names, identifiers, geofences,
/// accuracy, source, bounds, or export time. Validation
/// and trimming happen before the first byte, so a refused
/// export writes nothing; an I/O failure mid-file is the
/// caller's to delete. Points are streamed one at a time —
/// an unlimited trail never becomes one giant string.
///
/// # Errors
///
/// Returns [`GpxExportError`] for an empty trail, a trim
/// that removes everything, invalid options/points, or a
/// writer failure.
#[expect(clippy::too_many_lines)]
pub fn write_gpx<W: std::io::Write>(
    trail: &LocationTrail,
    options: GpxExportOptions,
    writer: &mut W,
) -> std::result::Result<GpxExportStats, GpxExportError> {
    if !options.trim_ends_m.is_finite() || options.trim_ends_m < 0.0 {
        return Err(GpxExportError::InvalidOptions);
    }
    let points = trail.points();
    if points.is_empty() {
        return Err(GpxExportError::Empty);
    }
    // Validate everything before writing anything.
    let mut previous_at: Option<u64> = None;
    for point in points {
        if !point.lat.is_finite()
            || !(-90.0..=90.0).contains(&point.lat)
            || !point.lon.is_finite()
            || !(-180.0..=180.0).contains(&point.lon)
            || previous_at.is_some_and(|at| point.at_millis < at)
            || (options.include_timestamps && gpx_timestamp(point.at_millis).is_none())
        {
            return Err(GpxExportError::InvalidPoint);
        }
        previous_at = Some(point.at_millis);
    }
    let first = points[0];
    let last = points[points.len() - 1];
    let decimals = match options.precision {
        SharePrecision::Exact => 7,
        SharePrecision::Neighbourhood => 5,
        SharePrecision::City => 4,
    };
    // Transform first (snap + trim + dedupe), still without
    // writing, so TrimmedAway also writes nothing.
    let mut export_points: Vec<(f64, f64, u64, Option<f64>)> = Vec::new();
    let mut omitted = 0usize;
    for point in points {
        if options.trim_ends_m > 0.0
            && (haversine_m(first.lat, first.lon, point.lat, point.lon) <= options.trim_ends_m
                || haversine_m(last.lat, last.lon, point.lat, point.lon) <= options.trim_ends_m)
        {
            omitted += 1;
            continue;
        }
        // Snap on one grid anchored at the trail's first
        // latitude: per-point snapping (sender-side) lets
        // the longitude step drift with latitude, which
        // would zigzag a straight trail east-west.
        let grid = options.precision.grid_m();
        let (snapped_lat, snapped_lon) = if grid <= 0.0 {
            (point.lat, point.lon)
        } else {
            let lat_step = grid / 111_320.0;
            let lon_step = grid / (111_320.0 * first.lat.to_radians().cos().abs().max(0.01));
            (
                ((point.lat / lat_step).round() * lat_step).clamp(-90.0, 90.0),
                ((point.lon / lon_step).round() * lon_step).clamp(-180.0, 180.0),
            )
        };
        // Snapping can collapse neighbours onto one grid
        // centre. Without timestamps the repeats carry no
        // information (and would reveal how long the sharer
        // stayed), so they are dropped; with timestamps the
        // user explicitly asked for the time series.
        if !options.include_timestamps
            && export_points.last().is_some_and(|(lat, lon, _, _)| {
                lat.to_bits() == snapped_lat.to_bits() && lon.to_bits() == snapped_lon.to_bits()
            })
        {
            omitted += 1;
            continue;
        }
        // Elevation exports only at exact precision, like
        // the sender-side snap: a neighbourhood trail must
        // not keep the height that names a floor.
        let elevation = if options.precision == SharePrecision::Exact {
            point.elevation_m.filter(|e| valid_elevation_m(*e))
        } else {
            None
        };
        export_points.push((snapped_lat, snapped_lon, point.at_millis, elevation));
    }
    if export_points.is_empty() {
        return Err(GpxExportError::TrimmedAway);
    }
    writeln!(writer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;
    writeln!(
        writer,
        "<gpx version=\"1.1\" creator=\"AetherMesh\" \
         xmlns=\"http://www.topografix.com/GPX/1/1\">"
    )?;
    writeln!(writer, "  <trk>")?;
    writeln!(writer, "    <name>Location trail</name>")?;
    let mut stats = GpxExportStats {
        points_written: 0,
        points_omitted: omitted,
        segments: 0,
    };
    let mut previous_at: Option<u64> = None;
    for (lat, lon, at_millis, elevation) in &export_points {
        let new_segment = previous_at
            .is_none_or(|previous| at_millis.saturating_sub(previous) > GPX_SEGMENT_GAP_MILLIS);
        if new_segment {
            if stats.segments > 0 {
                writeln!(writer, "    </trkseg>")?;
            }
            writeln!(writer, "    <trkseg>")?;
            stats.segments += 1;
        }
        let ele = elevation.map_or_default(|e| format!("<ele>{e:.1}</ele>"));
        if options.include_timestamps {
            // Validated above; the fallback is unreachable
            // and writes no fabricated time.
            let time = gpx_timestamp(*at_millis).unwrap_or_default();
            writeln!(
                writer,
                "      <trkpt lat=\"{lat:.decimals$}\" lon=\"{lon:.decimals$}\">\
                 {ele}<time>{time}</time></trkpt>"
            )?;
        } else if ele.is_empty() {
            writeln!(
                writer,
                "      <trkpt lat=\"{lat:.decimals$}\" lon=\"{lon:.decimals$}\"/>"
            )?;
        } else {
            writeln!(
                writer,
                "      <trkpt lat=\"{lat:.decimals$}\" lon=\"{lon:.decimals$}\">\
                 {ele}</trkpt>"
            )?;
        }
        stats.points_written += 1;
        previous_at = Some(*at_millis);
    }
    writeln!(writer, "    </trkseg>")?;
    writeln!(writer, "  </trk>")?;
    writeln!(writer, "</gpx>")?;
    writer.flush()?;
    Ok(stats)
}

/// A trail as a GPX string under `options` (see
/// [`write_gpx`] for the privacy contract). Prefer
/// `write_gpx` to a file for very long trails.
///
/// # Errors
///
/// Same refusals as [`write_gpx`].
pub fn trail_to_gpx(
    trail: &LocationTrail,
    options: GpxExportOptions,
) -> std::result::Result<String, GpxExportError> {
    let mut bytes = Vec::new();
    write_gpx(trail, options, &mut bytes)?;
    // GPX output is ASCII by construction.
    Ok(String::from_utf8(bytes).unwrap_or_default())
}

/// What a GPX import read, for an honest status line.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GpxImportStats {
    /// Valid points of the chosen kind (track, else route,
    /// else waypoints).
    pub points_read: usize,
    /// Points kept on the drawn trail after thinning.
    pub points_kept: usize,
    /// Points skipped for invalid coordinates.
    pub points_skipped: usize,
    /// Track segments (or routes) the points came from.
    pub segments: usize,
    /// Whether every kept point carried a real timestamp
    /// from the file (missing times are filled with the
    /// import time for ordering only, never presented as
    /// recorded times).
    pub has_timestamps: bool,
    /// Lowest elevation in the file, metres, when present.
    pub min_elevation_m: Option<f64>,
    /// Highest elevation in the file, metres, when present.
    pub max_elevation_m: Option<f64>,
}

/// A trail imported from a GPX file.
#[derive(Clone, Debug)]
pub struct GpxImport {
    /// The imported trail (manual/unknown accuracy: an
    /// imported file proves no GPS accuracy, so it can
    /// never fire a geofence).
    pub trail: LocationTrail,
    /// Sanitised track/metadata name from the file, when
    /// present. Local display only.
    pub name: Option<String>,
    /// Import counts for the status line.
    pub stats: GpxImportStats,
}

/// Why a GPX import was refused. Messages never carry
/// coordinates or file contents.
#[derive(Debug)]
pub enum GpxImportError {
    /// Not a GPX document (no `<gpx>` root).
    NotGpx,
    /// The document declares a DOCTYPE/ENTITY — refused
    /// outright, so no external-entity or entity-expansion
    /// attack surface exists.
    UnsafeXml,
    /// No usable track/route/waypoint points.
    Empty,
    /// Reading the file failed.
    Io(std::io::Error),
}

impl std::fmt::Display for GpxImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotGpx => write!(f, "that file is not a GPX document"),
            Self::UnsafeXml => write!(f, "that GPX file declares entities and was refused"),
            Self::Empty => write!(f, "that GPX file has no usable points"),
            Self::Io(error) => write!(f, "could not read the GPX file: {error}"),
        }
    }
}

impl std::error::Error for GpxImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for GpxImportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// One raw point as read, before kind selection/thinning.
#[derive(Clone, Copy)]
struct RawGpxPoint {
    lat: f64,
    lon: f64,
    at_millis: Option<u64>,
    elevation_m: Option<f64>,
    segment: u32,
}

/// Which point element a raw point came from. Track points
/// win, then route points, then waypoints — a file with
/// both a track and stray waypoints imports the track.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GpxPointKind {
    Track,
    Route,
    Waypoint,
}

/// Decode the five predefined XML entities plus numeric
/// character references; anything else is left literal
/// (entity declarations are refused before this can run).
fn decode_xml_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let Some(end) = tail.find(';').filter(|end| *end <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|dec| dec.parse::<u32>().ok())
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch) => out.push(ch),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Attribute value from a tag body (`lat="…"` / `lon='…'`),
/// entity-decoded. Attribute names match whole, so `lat`
/// never matches inside another name.
fn gpx_attr(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        // Skip to the next attribute-name start.
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let name_start = idx;
        while idx < bytes.len()
            && !bytes[idx].is_ascii_whitespace()
            && bytes[idx] != b'='
            && bytes[idx] != b'/'
        {
            idx += 1;
        }
        let attr_name = &tag[name_start..idx];
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'=' {
            // Valueless token (the element name itself, or
            // junk): move past it and keep scanning.
            if idx == name_start {
                idx += 1;
            }
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() || (bytes[idx] != b'"' && bytes[idx] != b'\'') {
            return None;
        }
        let quote = bytes[idx];
        idx += 1;
        let value_start = idx;
        while idx < bytes.len() && bytes[idx] != quote {
            idx += 1;
        }
        let value = &tag[value_start..idx.min(bytes.len())];
        idx = (idx + 1).min(bytes.len());
        if attr_name == name {
            return Some(decode_xml_entities(value));
        }
    }
    None
}

/// Parse an RFC 3339 timestamp to unix millis. Accepts
/// `Z` and numeric offsets, optional fractional seconds;
/// validates the calendar date (leap years included) and
/// refuses pre-1970 times rather than wrapping.
fn parse_rfc3339_millis(text: &str) -> Option<u64> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> { text.get(from..from + len)?.parse().ok() };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    // Fractional seconds and the zone designator.
    let mut idx = 19;
    let mut millis: i64 = 0;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let frac = &text[start..idx.min(start + 3)];
        millis = frac.parse::<i64>().ok()? * 10_i64.pow(u32::try_from(3 - frac.len()).unwrap_or(0));
    }
    let offset_secs: i64 = match bytes.get(idx) {
        Some(b'Z' | b'z') if idx + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) => {
            let rest = text.get(idx + 1..)?;
            let (off_hour, off_minute) = match rest.len() {
                5 if rest.as_bytes()[2] == b':' => (
                    rest[..2].parse::<i64>().ok()?,
                    rest[3..].parse::<i64>().ok()?,
                ),
                4 => (
                    rest[..2].parse::<i64>().ok()?,
                    rest[2..].parse::<i64>().ok()?,
                ),
                2 => (rest.parse::<i64>().ok()?, 0),
                _ => return None,
            };
            if off_hour > 23 || off_minute > 59 {
                return None;
            }
            let magnitude = off_hour * 3_600 + off_minute * 60;
            if *sign == b'-' { -magnitude } else { magnitude }
        }
        _ => return None,
    };
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second.min(59) - offset_secs;
    u64::try_from(secs.checked_mul(1_000)?.checked_add(millis)?).ok()
}

/// Sanitise an imported name for local display: control
/// characters stripped, whitespace collapsed, length
/// bounded (a display bound, not a data cap — the trail
/// itself is unlimited).
fn sanitise_gpx_name(raw: &str) -> Option<String> {
    let cleaned: String = decode_xml_entities(raw)
        .chars()
        .filter(|ch| !ch.is_control())
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(collapsed.chars().take(120).collect())
}

/// Import a trail from a GPX 1.0/1.1 document, streaming.
///
/// Track points win, then route points, then waypoints.
/// The parser is a bounded tokenizer, not a general XML
/// parser: no DOCTYPE/ENTITY (refused — no XXE or
/// entity-expansion surface), no external fetches, tag and
/// text buffers capped, namespaces tolerated by local
/// name. Points are unlimited; the kept trail thins like
/// a live one (10 m / 60 s, segment endpoints kept) while
/// distance accumulates from every point **within** its
/// segment, so a segment jump never invents travel.
/// Waypoint-only files import as a point set with zero
/// distance. Invalid-coordinate points are skipped and
/// counted, never fatal unless nothing usable remains.
/// Missing timestamps are filled with `imported_at_millis`
/// for ordering only and reported via
/// [`GpxImportStats::has_timestamps`].
///
/// # Errors
///
/// Returns [`GpxImportError`] for a non-GPX document, an
/// entity declaration, no usable points, or a read
/// failure.
#[expect(clippy::too_many_lines)]
pub fn read_gpx<R: std::io::BufRead>(
    reader: &mut R,
    imported_at_millis: u64,
) -> std::result::Result<GpxImport, GpxImportError> {
    /// Tag buffer cap (attributes included). A longer tag
    /// is junk, not a point.
    const MAX_TAG_BYTES: usize = 8_192;
    /// Text buffer cap for `<time>`/`<name>`/`<ele>`.
    const MAX_TEXT_BYTES: usize = 4_096;

    // Streaming tokenizer: text / tag / comment / CDATA.
    #[derive(PartialEq)]
    enum Mode {
        Text,
        Tag,
        Comment,
        Cdata,
    }

    let mut track_points: Vec<RawGpxPoint> = Vec::new();
    let mut route_points: Vec<RawGpxPoint> = Vec::new();
    let mut waypoints: Vec<RawGpxPoint> = Vec::new();
    let mut skipped = 0usize;
    let mut segment: u32 = 0;
    let mut in_track = false;
    let mut seen_gpx = false;
    let mut current: Option<(GpxPointKind, RawGpxPoint)> = None;
    let mut text_element: Option<&'static str> = None;
    let mut track_name: Option<String> = None;
    let mut metadata_name: Option<String> = None;

    let mut mode = Mode::Text;
    let mut tag: Vec<u8> = Vec::new();
    let mut text: Vec<u8> = Vec::new();
    let mut end_watch: Vec<u8> = Vec::new(); // comment/CDATA end watch

    let process_text = |raw: &[u8],
                        current: &mut Option<(GpxPointKind, RawGpxPoint)>,
                        text_element: Option<&'static str>,
                        track_name: &mut Option<String>,
                        metadata_name: &mut Option<String>,
                        in_track: bool| {
        let Some(element) = text_element else {
            return;
        };
        let value = String::from_utf8_lossy(raw);
        match element {
            "time" => {
                if let Some((_, point)) = current {
                    point.at_millis = parse_rfc3339_millis(&value);
                }
            }
            "ele" => {
                if let Some((_, point)) = current {
                    point.elevation_m = value
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .filter(|ele| ele.is_finite());
                }
            }
            "name" if current.is_none() => {
                if in_track {
                    if track_name.is_none() {
                        *track_name = sanitise_gpx_name(&value);
                    }
                } else if metadata_name.is_none() {
                    *metadata_name = sanitise_gpx_name(&value);
                }
            }
            _ => {}
        }
    };

    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let mut consumed = 0usize;
        for &byte in chunk {
            consumed += 1;
            match mode {
                Mode::Text => {
                    if byte == b'<' {
                        process_text(
                            &text,
                            &mut current,
                            text_element,
                            &mut track_name,
                            &mut metadata_name,
                            in_track,
                        );
                        text.clear();
                        tag.clear();
                        mode = Mode::Tag;
                    } else if text.len() < MAX_TEXT_BYTES {
                        text.push(byte);
                    }
                }
                Mode::Tag => {
                    if byte == b'>' {
                        mode = Mode::Text;
                        let raw = String::from_utf8_lossy(&tag).into_owned();
                        tag.clear();
                        let body = raw.trim();
                        if body.starts_with("!DOCTYPE") || body.starts_with("!ENTITY") {
                            return Err(GpxImportError::UnsafeXml);
                        }
                        if body.starts_with('?') || body.starts_with('!') {
                            continue; // declaration / processing instruction
                        }
                        let (closing, body) = match body.strip_prefix('/') {
                            Some(rest) => (true, rest.trim_start()),
                            None => (false, body),
                        };
                        let self_closing = !closing && body.ends_with('/');
                        let name_end = body
                            .find(|ch: char| ch.is_whitespace() || ch == '/')
                            .unwrap_or(body.len());
                        let full_name = &body[..name_end];
                        let local = full_name.rsplit(':').next().unwrap_or(full_name);
                        if !seen_gpx {
                            if closing || local != "gpx" {
                                return Err(GpxImportError::NotGpx);
                            }
                            seen_gpx = true;
                            continue;
                        }
                        match (local, closing) {
                            ("trk", false) => in_track = true,
                            ("trk", true) => in_track = false,
                            ("trkseg" | "rte", false) if !self_closing => {
                                segment = segment.saturating_add(1);
                            }
                            ("trkpt" | "rtept" | "wpt", false) => {
                                let kind = match local {
                                    "trkpt" => GpxPointKind::Track,
                                    "rtept" => GpxPointKind::Route,
                                    _ => GpxPointKind::Waypoint,
                                };
                                let lat = gpx_attr(body, "lat")
                                    .and_then(|value| value.trim().parse::<f64>().ok());
                                let lon = gpx_attr(body, "lon")
                                    .and_then(|value| value.trim().parse::<f64>().ok());
                                match (lat, lon) {
                                    (Some(lat), Some(lon))
                                        if lat.is_finite()
                                            && (-90.0..=90.0).contains(&lat)
                                            && lon.is_finite()
                                            && (-180.0..=180.0).contains(&lon) =>
                                    {
                                        let point = RawGpxPoint {
                                            lat,
                                            lon,
                                            at_millis: None,
                                            elevation_m: None,
                                            segment,
                                        };
                                        if self_closing {
                                            match kind {
                                                GpxPointKind::Track => track_points.push(point),
                                                GpxPointKind::Route => route_points.push(point),
                                                GpxPointKind::Waypoint => waypoints.push(point),
                                            }
                                        } else {
                                            current = Some((kind, point));
                                        }
                                    }
                                    _ => {
                                        skipped += 1;
                                        current = None;
                                    }
                                }
                            }
                            ("trkpt" | "rtept" | "wpt", true) => {
                                if let Some((kind, point)) = current.take() {
                                    match kind {
                                        GpxPointKind::Track => track_points.push(point),
                                        GpxPointKind::Route => route_points.push(point),
                                        GpxPointKind::Waypoint => waypoints.push(point),
                                    }
                                }
                                text_element = None;
                            }
                            ("time" | "ele" | "name", false) if !self_closing => {
                                text_element = Some(match local {
                                    "time" => "time",
                                    "ele" => "ele",
                                    _ => "name",
                                });
                                text.clear();
                            }
                            ("time" | "ele" | "name", true) => {
                                // Text was processed at '<'.
                                text_element = None;
                            }
                            _ => {}
                        }
                    } else {
                        tag.push(byte);
                        if tag == b"!--" {
                            mode = Mode::Comment;
                            end_watch.clear();
                        } else if tag == b"![CDATA[" {
                            mode = Mode::Cdata;
                            end_watch.clear();
                        } else if tag.len() > MAX_TAG_BYTES {
                            // Junk tag: drop it and resync on
                            // the next '<' as text.
                            tag.clear();
                            mode = Mode::Text;
                        }
                    }
                }
                Mode::Comment => {
                    end_watch.push(byte);
                    if end_watch.len() > 3 {
                        end_watch.remove(0);
                    }
                    if end_watch == b"-->" {
                        end_watch.clear();
                        mode = Mode::Text;
                    }
                }
                Mode::Cdata => {
                    end_watch.push(byte);
                    if end_watch.len() > 3 {
                        let overflow = end_watch.remove(0);
                        if text.len() < MAX_TEXT_BYTES {
                            text.push(overflow);
                        }
                    }
                    if end_watch == b"]]>" {
                        end_watch.clear();
                        mode = Mode::Text;
                    }
                }
            }
        }
        reader.consume(consumed);
    }
    if !seen_gpx {
        return Err(GpxImportError::NotGpx);
    }
    let (mut raw_points, is_waypoints) = if !track_points.is_empty() {
        (track_points, false)
    } else if !route_points.is_empty() {
        (route_points, false)
    } else if !waypoints.is_empty() {
        (waypoints, true)
    } else {
        return Err(GpxImportError::Empty);
    };
    let points_read = raw_points.len();
    let segments = {
        let mut ids: Vec<u32> = raw_points.iter().map(|point| point.segment).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    };
    let has_timestamps = raw_points.iter().all(|point| point.at_millis.is_some());
    let (mut min_elevation, mut max_elevation): (Option<f64>, Option<f64>) = (None, None);
    for point in &raw_points {
        if let Some(ele) = point.elevation_m {
            min_elevation = Some(min_elevation.map_or(ele, |min: f64| min.min(ele)));
            max_elevation = Some(max_elevation.map_or(ele, |max: f64| max.max(ele)));
        }
    }
    // Distance from every point, within segments only, in
    // file order — a segment jump is not travel, and a
    // waypoint set has no route at all.
    let mut distance_m = 0.0;
    if !is_waypoints {
        for pair in raw_points.windows(2) {
            if pair[0].segment == pair[1].segment {
                distance_m += haversine_m(pair[0].lat, pair[0].lon, pair[1].lat, pair[1].lon);
            }
        }
    }
    // Chronological order when the file carries times;
    // otherwise file order with the import time filling
    // gaps for ordering only.
    if has_timestamps {
        raw_points.sort_by_key(|point| point.at_millis.unwrap_or(0));
    }
    let mut previous_at = imported_at_millis;
    let mut kept: Vec<TrailPoint> = Vec::new();
    let total = raw_points.len();
    for (idx, raw) in raw_points.into_iter().enumerate() {
        let at_millis =
            raw.at_millis
                .unwrap_or(previous_at)
                .max(if has_timestamps { 0 } else { previous_at });
        previous_at = at_millis;
        let point = TrailPoint {
            lat: raw.lat,
            lon: raw.lon,
            // Unknown accuracy, honestly: an imported file
            // proves no fix quality, and manual points can
            // never fire a geofence.
            accuracy_meters: MAX_LOCATION_ACCURACY_METERS,
            source: LocationSource::Manual,
            // The file's `<ele>` is kept (implausible values
            // dropped): it is what the elevation profile of
            // an imported trail is drawn from. It never
            // leaves this device except in an explicit
            // exact-precision GPX export.
            elevation_m: raw.elevation_m.filter(|e| valid_elevation_m(*e)),
            at_millis,
        };
        let segment_end = idx + 1 == total;
        let keep = match kept.last() {
            None => true,
            Some(prev) => {
                segment_end
                    || haversine_m(prev.lat, prev.lon, point.lat, point.lon) >= MIN_POINT_SPACING_M
                    || point.at_millis.saturating_sub(prev.at_millis) >= MIN_POINT_INTERVAL_MILLIS
            }
        };
        if keep {
            kept.push(point);
        }
    }
    // Segment endpoints in the middle of the file: the
    // thinning above keeps spacing/interval points; a
    // segment's last point before a jump may thin out,
    // which only shortens the drawn line, never invents
    // one. Distance already counted every point.
    let points_kept = kept.len();
    let trail = LocationTrail::restore(kept, distance_m, points_read as u64)
        .ok_or(GpxImportError::Empty)?;
    Ok(GpxImport {
        trail,
        name: track_name.or(metadata_name),
        stats: GpxImportStats {
            points_read,
            points_kept,
            points_skipped: skipped,
            segments,
            has_timestamps,
            min_elevation_m: min_elevation,
            max_elevation_m: max_elevation,
        },
    })
}

/// Import a trail from a GPX string (see [`read_gpx`]).
/// Prefer `read_gpx` over a buffered file for large
/// trails — the file never becomes one giant string.
///
/// # Errors
///
/// Same refusals as [`read_gpx`].
pub fn gpx_to_trail(
    text: &str,
    imported_at_millis: u64,
) -> std::result::Result<GpxImport, GpxImportError> {
    read_gpx(
        &mut std::io::Cursor::new(text.as_bytes()),
        imported_at_millis,
    )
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
    let centre_lat = f64::midpoint(min_lat, max_lat).clamp(-90.0, 90.0);
    let centre_lon_unwrapped = f64::midpoint(min_lon, max_lon);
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

/// One point of an [`ElevationProfile`]: how far along the
/// kept trail, and how high.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ElevationSample {
    /// Cumulative distance along the kept trail, metres.
    pub distance_m: f64,
    /// Elevation, metres above sea level.
    pub elevation_m: f64,
}

/// Elevation profile of a trail, computed locally from the
/// points that actually carried a height (GPS altitude or
/// GPX `<ele>`). Points without elevation are skipped, never
/// interpolated or read as 0 m, and the coverage counts say
/// how much of the trail the profile really rests on.
#[derive(Clone, Debug, PartialEq)]
pub struct ElevationProfile {
    /// Samples in trail order, distance ascending.
    pub samples: Vec<ElevationSample>,
    /// Lowest sampled elevation, metres.
    pub min_m: f64,
    /// Highest sampled elevation, metres.
    pub max_m: f64,
    /// Total ascent, metres, with a 3 m hysteresis so GPS
    /// vertical jitter on flat ground does not accumulate
    /// into a mountain.
    pub gain_m: f64,
    /// Total descent, metres, same hysteresis.
    pub loss_m: f64,
    /// Most recent sampled elevation, metres.
    pub current_m: f64,
    /// Steepest ascent between samples at least 20 m apart
    /// horizontally, percent (rise / run * 100), when any
    /// such segment climbs.
    pub steepest_ascent_percent: Option<f64>,
    /// Steepest descent, percent, negative, same rule.
    pub steepest_descent_percent: Option<f64>,
    /// Kept points that carried a usable elevation.
    pub points_with_elevation: usize,
    /// Kept points in total.
    pub points_total: usize,
}

/// Vertical change that must accumulate before it counts as
/// gain/loss. Phone GPS altitude wanders by metres while
/// standing still; without this, a flat walk "climbs"
/// hundreds of metres.
const ELEVATION_HYSTERESIS_M: f64 = 3.0;
/// Shortest horizontal run a grade is computed over, so two
/// noisy fixes 11 m apart cannot claim a 40% wall.
const GRADE_MIN_RUN_M: f64 = 20.0;

/// Build the elevation profile of a trail, or `None` when
/// fewer than two kept points carry a usable elevation —
/// one height is a fact for the caption, not a profile, and
/// no height at all must render nothing rather than a flat
/// line at sea level.
#[must_use]
pub fn elevation_profile(trail: &LocationTrail) -> Option<ElevationProfile> {
    let points = trail.points();
    let mut samples: Vec<ElevationSample> = Vec::new();
    let mut distance_m = 0.0;
    let mut previous: Option<&TrailPoint> = None;
    for point in points {
        if let Some(prev) = previous {
            distance_m += haversine_m(prev.lat, prev.lon, point.lat, point.lon);
        }
        previous = Some(point);
        if let Some(elevation) = point.elevation_m.filter(|e| valid_elevation_m(*e)) {
            samples.push(ElevationSample {
                distance_m,
                elevation_m: elevation,
            });
        }
    }
    if samples.len() < 2 {
        return None;
    }
    let mut min_m = f64::INFINITY;
    let mut max_m = f64::NEG_INFINITY;
    for sample in &samples {
        min_m = min_m.min(sample.elevation_m);
        max_m = max_m.max(sample.elevation_m);
    }
    // Hysteresis gain/loss: only a swing of at least the
    // threshold from the last counted height counts, and
    // the anchor moves to the new height when it does.
    let (mut gain_m, mut loss_m) = (0.0, 0.0);
    let mut anchor = samples[0].elevation_m;
    for sample in &samples[1..] {
        let delta = sample.elevation_m - anchor;
        if delta >= ELEVATION_HYSTERESIS_M {
            gain_m += delta;
            anchor = sample.elevation_m;
        } else if delta <= -ELEVATION_HYSTERESIS_M {
            loss_m += -delta;
            anchor = sample.elevation_m;
        }
    }
    let (mut steepest_ascent, mut steepest_descent): (Option<f64>, Option<f64>) = (None, None);
    for pair in samples.windows(2) {
        let run = pair[1].distance_m - pair[0].distance_m;
        if run < GRADE_MIN_RUN_M {
            continue;
        }
        let grade = (pair[1].elevation_m - pair[0].elevation_m) / run * 100.0;
        if grade > 0.0 {
            steepest_ascent = Some(steepest_ascent.map_or(grade, |best: f64| best.max(grade)));
        } else if grade < 0.0 {
            steepest_descent = Some(steepest_descent.map_or(grade, |best: f64| best.min(grade)));
        }
    }
    Some(ElevationProfile {
        current_m: samples[samples.len() - 1].elevation_m,
        points_with_elevation: samples.len(),
        points_total: points.len(),
        samples,
        min_m,
        max_m,
        gain_m,
        loss_m,
        steepest_ascent_percent: steepest_ascent,
        steepest_descent_percent: steepest_descent,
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
        // honestly uncertain and changes nothing. The proof
        // radius is twice the stated accuracy: Android's
        // accuracy is a 68%-confidence radius, so treating it
        // as a hard bound would "prove" arrival roughly one
        // time in three while the sharer is still outside;
        // 2x is ~99% confidence for a 2-D Gaussian fix.
        let proof_radius = point.accuracy_meters * 2.0;
        let proven = if distance + proof_radius <= self.fence.radius_m {
            GeofenceSide::Inside
        } else if distance - proof_radius > self.fence.exit_radius_m() {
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
            elevation_m: None,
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
                23.8103 + f64::from(i) * 0.000_005,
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
    fn speed_and_heading_need_movement_beyond_accuracy() {
        let mut trail = LocationTrail::new();
        // Two kept points ~111 m apart but each ±80 m: the
        // segment is inside the combined accuracy, so no
        // speed or heading is invented from jitter.
        trail.record(point(23.8103, 90.4125, 80.0, 0));
        trail.record(point(23.8113, 90.4125, 80.0, 30_000));
        assert_eq!(trail.points().len(), 2);
        assert!(trail.current_speed_mps(30_000).is_none());
        assert!(trail.heading_deg().is_none());
        // A further ~1.1 km with tight fixes: real motion.
        trail.record(point(23.8213, 90.4125, 10.0, 60_000));
        assert!(trail.current_speed_mps(60_000).is_some());
        assert!(trail.heading_deg().is_some());
    }

    #[test]
    fn trail_decimates_instead_of_capping_the_share() {
        let mut trail = LocationTrail::new();
        for i in 0..5_000u32 {
            // ~22 m steps, 10 s apart: every point is kept
            // until decimation thins the history.
            trail.record(point(
                23.0 + f64::from(i) * 0.0002,
                90.0,
                5.0,
                u64::from(i) * 10_000,
            ));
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
        // A centre point whose stated accuracy fits the fence
        // once but not at the 2x proof radius (68% radius
        // treated as a bound would false-alert) proves
        // nothing either: 0 + 2*200 > 250.
        for i in 0..3 {
            assert_eq!(
                w.evaluate(&point(23.8103, 90.4125, 200.0, 150_000 + i * 30_000)),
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
            elevation_m: None,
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
        // Snap offset plus the fix's own 8 m error: a max()
        // here would understate the radius.
        assert!(hood.accuracy_meters >= 353.0 + 8.0);
        assert!(
            haversine_m(fix.lat, fix.lon, hood.lat, hood.lon) + fix.accuracy_meters
                <= hood.accuracy_meters,
            "snap plus fix error must stay inside the stated accuracy"
        );
        let city = SharePrecision::City.apply(fix);
        assert!(city.accuracy_meters >= 3_535.0 + 8.0);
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
    #[test]
    fn gpx_export_defaults_are_private_and_identifier_free() {
        // ~1.1 km north walk; defaults snap to the area
        // grid, drop times, and trim 250 m from both ends.
        let mut trail = LocationTrail::new();
        for i in 0..12u32 {
            trail.record(point(
                23.8103 + f64::from(i) * 0.001,
                90.4125,
                8.0,
                u64::from(i) * 30_000,
            ));
        }
        let mut bytes = Vec::new();
        let stats = write_gpx(&trail, GpxExportOptions::default(), &mut bytes).unwrap();
        let gpx = String::from_utf8(bytes).unwrap();
        assert!(gpx.starts_with("<?xml version=\"1.0\""));
        assert!(gpx.contains("<gpx version=\"1.1\" creator=\"AetherMesh\""));
        assert!(gpx.contains("<name>Location trail</name>"));
        // No times, accuracy, source, bounds, or metadata.
        for forbidden in [
            "<time>",
            "accuracy",
            "source",
            "<bounds",
            "<metadata",
            "Home",
        ] {
            assert!(!gpx.contains(forbidden), "{forbidden} in {gpx}");
        }
        // Endpoints are trimmed and written points are
        // snapped (the exact start coordinate never appears).
        assert!(stats.points_omitted >= 4, "{stats:?}");
        assert!(stats.points_written >= 1);
        assert_eq!(stats.points_written + stats.points_omitted, 12);
        assert!(!gpx.contains("23.8103000"));
        assert_eq!(gpx.matches("<trkpt ").count(), stats.points_written);
        // One fixed snap grid: a due-north trail keeps one
        // longitude instead of zigzagging east-west.
        let lons: std::collections::HashSet<&str> = gpx
            .split("lon=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        assert_eq!(lons.len(), 1, "{lons:?}");
        // Defaults really are the private choices.
        let defaults = GpxExportOptions::default();
        assert_eq!(defaults.precision, SharePrecision::Neighbourhood);
        assert!(!defaults.include_timestamps);
        assert_eq!(defaults.trim_ends_m, 250.0);
    }

    #[test]
    fn gpx_export_exact_times_and_segments_are_opt_in() {
        let mut trail = LocationTrail::new();
        // 2026-12-19T10:00:00Z, then +60 s, then a >5 min
        // silence that must split the segment.
        trail.record(point(23.8103, 90.4125, 8.0, 1_797_674_400_000));
        trail.record(point(23.8203, 90.4125, 8.0, 1_797_674_460_000));
        trail.record(point(23.8303, 90.4125, 8.0, 1_797_675_060_000));
        let options = GpxExportOptions {
            precision: SharePrecision::Exact,
            include_timestamps: true,
            trim_ends_m: 0.0,
        };
        let mut bytes = Vec::new();
        let stats = write_gpx(&trail, options, &mut bytes).unwrap();
        let gpx = String::from_utf8(bytes).unwrap();
        assert_eq!(stats.points_written, 3);
        assert_eq!(stats.points_omitted, 0);
        assert_eq!(stats.segments, 2);
        assert!(
            gpx.contains("lat=\"23.8103000\" lon=\"90.4125000\""),
            "{gpx}"
        );
        assert!(gpx.contains("<time>2026-12-19T10:00:00Z</time>"), "{gpx}");
        assert_eq!(gpx.matches("<trkseg>").count(), 2);
        // String convenience agrees.
        assert_eq!(trail_to_gpx(&trail, options).unwrap(), gpx);
        // Timestamp conversion edges.
        assert_eq!(gpx_timestamp(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(
            gpx_timestamp(951_782_400_000).unwrap(),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn gpx_export_refusals_write_nothing() {
        let empty = LocationTrail::new();
        let mut bytes = Vec::new();
        assert!(matches!(
            write_gpx(&empty, GpxExportOptions::default(), &mut bytes),
            Err(GpxExportError::Empty)
        ));
        assert_eq!(bytes, Vec::<u8>::new());
        // A short trail trimmed from both ends: honest
        // refusal, not an empty "success" file.
        let mut short = LocationTrail::new();
        short.record(point(23.8103, 90.4125, 8.0, 0));
        short.record(point(23.8113, 90.4125, 8.0, 60_000));
        assert!(matches!(
            write_gpx(&short, GpxExportOptions::default(), &mut bytes),
            Err(GpxExportError::TrimmedAway)
        ));
        assert_eq!(bytes, Vec::<u8>::new());
        // Bad options refuse too; no trim exports the short
        // trail fine (city snap dedupes without times).
        let bad = GpxExportOptions {
            trim_ends_m: -1.0,
            ..GpxExportOptions::default()
        };
        assert!(matches!(
            write_gpx(&short, bad, &mut bytes),
            Err(GpxExportError::InvalidOptions)
        ));
        let city = GpxExportOptions {
            precision: SharePrecision::City,
            include_timestamps: false,
            trim_ends_m: 0.0,
        };
        let stats = write_gpx(&short, city, &mut bytes).unwrap();
        assert_eq!(stats.points_written + stats.points_omitted, 2);
    }

    #[test]
    fn gpx_import_round_trips_export_and_reads_foreign_files() {
        // Our own exact+times export imports back.
        let mut trail = LocationTrail::new();
        trail.record(point(23.8103, 90.4125, 8.0, 1_700_000_000_000));
        trail.record(point(23.8203, 90.4125, 8.0, 1_700_000_120_000));
        let gpx = trail_to_gpx(
            &trail,
            GpxExportOptions {
                precision: SharePrecision::Exact,
                include_timestamps: true,
                trim_ends_m: 0.0,
            },
        )
        .unwrap();
        let imported = gpx_to_trail(&gpx, 1_800_000_000_000).unwrap();
        assert_eq!(imported.stats.points_read, 2);
        assert!(imported.stats.has_timestamps);
        assert_eq!(imported.trail.points()[0].at_millis, 1_700_000_000_000);
        assert!(imported.trail.distance_m() > 1_000.0);
        // Imported points are manual/unknown-accuracy.
        assert_eq!(imported.trail.points()[0].source, LocationSource::Manual);

        // Foreign file: namespace prefixes, entities, offset
        // times, elevation, two segments (the jump between
        // segments is not travel), one invalid point skipped,
        // stray waypoint ignored because a track exists.
        let foreign = r#"<?xml version="1.0"?>
<g:gpx version="1.1" xmlns:g="http://www.topografix.com/GPX/1/1">
 <g:metadata><g:name>Meta &amp; name</g:name></g:metadata>
 <g:wpt lat="0" lon="0"/>
 <g:trk><g:name>Morning &lt;walk&gt;</g:name>
  <g:trkseg>
   <g:trkpt lat="23.8103" lon="90.4125"><g:ele>12.5</g:ele><g:time>2026-12-19T06:00:00+06:00</g:time></g:trkpt>
   <g:trkpt lat="91" lon="90.4125"/>
   <g:trkpt lat='23.8203' lon='90.4125'><g:ele>20</g:ele><g:time>2026-12-19T06:02:00.500+06:00</g:time></g:trkpt>
  </g:trkseg>
  <g:trkseg>
   <g:trkpt lat="24.8103" lon="90.4125"><g:time>2026-12-19T07:00:00Z</g:time></g:trkpt>
   <g:trkpt lat="24.8203" lon="90.4125"><g:time>2026-12-19T07:02:00Z</g:time></g:trkpt>
  </g:trkseg>
 </g:trk>
</g:gpx>"#;
        let imported = gpx_to_trail(foreign, 0).unwrap();
        assert_eq!(imported.name.as_deref(), Some("Morning <walk>"));
        assert_eq!(imported.stats.points_read, 4);
        assert_eq!(imported.stats.points_skipped, 1);
        assert_eq!(imported.stats.segments, 2);
        assert_eq!(imported.stats.min_elevation_m, Some(12.5));
        assert_eq!(imported.stats.max_elevation_m, Some(20.0));
        // Two ~1.1 km segments; the ~111 km jump is excluded.
        assert!(
            (2_000.0..2_400.0).contains(&imported.trail.distance_m()),
            "{}",
            imported.trail.distance_m()
        );
        // +06:00 offset honoured: 06:00+06 == 00:00Z.
        assert_eq!(
            imported.trail.points()[0].at_millis,
            parse_rfc3339_millis("2026-12-19T00:00:00Z").unwrap()
        );
    }

    #[test]
    fn gpx_import_route_waypoint_and_no_time_fallbacks() {
        // Route-only file, no times: import time fills
        // ordering, has_timestamps says so honestly.
        let route = r#"<gpx version="1.1"><rte><name>Plan</name>
          <rtept lat="23.8103" lon="90.4125"/>
          <rtept lat="23.8203" lon="90.4125"/></rte></gpx>"#;
        let imported = gpx_to_trail(route, 123_456).unwrap();
        assert_eq!(imported.name.as_deref(), Some("Plan"));
        assert!(!imported.stats.has_timestamps);
        assert_eq!(imported.trail.points()[0].at_millis, 123_456);
        assert!(imported.trail.distance_m() > 1_000.0);
        // Waypoint-only: a point set, zero invented route.
        let wpts =
            r#"<gpx><wpt lat="23.8103" lon="90.4125"/><wpt lat="24.8103" lon="90.4125"/></gpx>"#;
        let imported = gpx_to_trail(wpts, 1).unwrap();
        assert_eq!(imported.stats.points_read, 2);
        assert_eq!(imported.trail.distance_m(), 0.0);
    }

    #[test]
    fn gpx_import_refuses_entities_and_non_gpx() {
        // XXE / entity expansion: refused before any point.
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE gpx [<!ENTITY x SYSTEM "file:///etc/passwd">]>
          <gpx><trk><trkseg><trkpt lat="1" lon="2"/></trkseg></trk></gpx>"#;
        assert!(matches!(
            gpx_to_trail(xxe, 0),
            Err(GpxImportError::UnsafeXml)
        ));
        assert!(matches!(
            gpx_to_trail("<html><body>hi</body></html>", 0),
            Err(GpxImportError::NotGpx)
        ));
        assert!(matches!(
            gpx_to_trail("<gpx version=\"1.1\"></gpx>", 0),
            Err(GpxImportError::Empty)
        ));
        assert!(matches!(gpx_to_trail("", 0), Err(GpxImportError::NotGpx)));
        // Calendar validation: 2026 is not a leap year.
        assert!(parse_rfc3339_millis("2026-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_millis("2024-02-29T00:00:00Z").is_some());
        assert!(parse_rfc3339_millis("2026-13-01T00:00:00Z").is_none());
    }

    #[test]
    fn elevation_profile_gain_loss_hysteresis_and_coverage() {
        // Flat jitter first (must not accumulate), then a
        // real climb, a point with no height, then descent.
        let mut trail = LocationTrail::new();
        let heights = [
            Some(100.0),
            Some(101.0),
            Some(99.5),
            Some(100.5),
            Some(130.0),
            None,
            Some(160.0),
            Some(120.0),
        ];
        for (i, elevation_m) in heights.into_iter().enumerate() {
            let mut p = point(
                23.8103 + f64::from(u32::try_from(i).unwrap_or(u32::MAX)) * 0.001,
                90.4125,
                8.0,
                u64::try_from(i).unwrap_or(u64::MAX) * 30_000,
            );
            p.elevation_m = elevation_m;
            trail.record(p);
        }
        let profile = elevation_profile(&trail).unwrap();
        assert_eq!(profile.points_with_elevation, 7);
        assert_eq!(profile.points_total, 8);
        assert_eq!(profile.min_m, 99.5);
        assert_eq!(profile.max_m, 160.0);
        assert_eq!(profile.current_m, 120.0);
        // Jitter under the 3 m hysteresis counts nothing;
        // the climb counts from the anchor, descent in full.
        assert!((profile.gain_m - 60.0).abs() < 0.6, "{}", profile.gain_m);
        assert!((profile.loss_m - 40.0).abs() < 0.01, "{}", profile.loss_m);
        assert!(profile.steepest_ascent_percent.is_some_and(|g| g > 20.0));
        assert!(profile.steepest_descent_percent.is_some_and(|g| g < -20.0));
        // Distances ascend along the trail.
        assert!(
            profile
                .samples
                .windows(2)
                .all(|w| w[1].distance_m > w[0].distance_m)
        );
        // No heights / one height: no invented flat profile.
        let mut bare = LocationTrail::new();
        bare.record(point(23.8103, 90.4125, 8.0, 0));
        bare.record(point(23.8203, 90.4125, 8.0, 60_000));
        assert!(elevation_profile(&bare).is_none());
        let mut one = LocationTrail::new();
        let mut p = point(23.8103, 90.4125, 8.0, 0);
        p.elevation_m = Some(50.0);
        one.record(p);
        one.record(point(23.8203, 90.4125, 8.0, 60_000));
        assert!(elevation_profile(&one).is_none());
    }

    #[test]
    fn gpx_elevation_round_trips_only_at_exact_precision() {
        let gpx = r#"<gpx version="1.1"><trk><trkseg>
          <trkpt lat="23.8103" lon="90.4125"><ele>12.5</ele></trkpt>
          <trkpt lat="23.8203" lon="90.4125"><ele>99.9</ele></trkpt>
          <trkpt lat="23.8303" lon="90.4125"><ele>99999</ele></trkpt>
        </trkseg></trk></gpx>"#;
        let imported = gpx_to_trail(gpx, 1_000).unwrap();
        let elevations: Vec<Option<f64>> = imported
            .trail
            .points()
            .iter()
            .map(|p| p.elevation_m)
            .collect();
        // Implausible height dropped, real ones kept.
        assert_eq!(elevations, vec![Some(12.5), Some(99.9), None]);
        assert!(elevation_profile(&imported.trail).is_some());
        let exact = GpxExportOptions {
            precision: SharePrecision::Exact,
            include_timestamps: false,
            trim_ends_m: 0.0,
        };
        let out = trail_to_gpx(&imported.trail, exact).unwrap();
        assert!(out.contains("<ele>12.5</ele>"), "{out}");
        assert!(out.contains("<ele>99.9</ele>"), "{out}");
        // Snapped export keeps no height.
        let snapped = GpxExportOptions {
            precision: SharePrecision::Neighbourhood,
            include_timestamps: false,
            trim_ends_m: 0.0,
        };
        let out = trail_to_gpx(&imported.trail, snapped).unwrap();
        assert!(!out.contains("<ele>"), "{out}");
    }

    #[test]
    fn snapped_precision_drops_elevation_sender_side() {
        let fix = LocationFix::gps(23.8103, 90.4125, 8.0)
            .unwrap()
            .with_elevation(Some(42.0));
        assert_eq!(SharePrecision::Exact.apply(fix).elevation_m, Some(42.0));
        assert_eq!(SharePrecision::Neighbourhood.apply(fix).elevation_m, None);
        assert_eq!(SharePrecision::City.apply(fix).elevation_m, None);
    }
}
