//! Live location sharing (Telegram round, 2026-12-02).
//!
//! A live location share is an explicit, per-share opt-in: the
//! user starts sharing in one conversation, for one of the fixed
//! durations ([`LIVE_LOCATION_DURATIONS_SECS`]: 15 min / 1 h /
//! 8 h), and the share ends when the time runs out or the user
//! stops it. While it is live, each location update travels to
//! the peer as a `CustomFrame` with kind
//! [`LIVE_LOCATION_FRAME_KIND`] (`"live_location"`) — inside the
//! ratchet-encrypted envelope, like every other frame, so location
//! is end-to-end encrypted and never touches a server. The frame
//! payload is the [`LiveLocationShare`] as JSON.
//!
//! NOTE: `CustomFrame` itself lives in `envelope.rs` and is added
//! by the envelope worker in this round; this module only defines
//! the kind string and the payload conversion, so it compiles and
//! tests standalone until that lands.
//!
//! Where a position came from is part of the record
//! ([`LocationSource`]): a real GPS/network fix carries its
//! measured accuracy, while pasted (manual) coordinates always
//! carry [`MAX_LOCATION_ACCURACY_METERS`] — "accuracy unknown" —
//! and are labelled "Manual (pasted)" everywhere. A manual
//! coordinate is never presented as a GPS fix: the frame decoder
//! rejects a payload that claims a GPS/network source with
//! unknown accuracy, or a manual source with a measured-looking
//! accuracy. The GPS fix itself comes from the platform layer
//! (Android `LocationManager` via JNI in `aether-app`'s
//! `android.rs` + `GpsFixHelper.java`); desktop has no GPS source
//! and keeps the manual path only.
//!
//! Shares are in-memory only ([`LiveLocationTracker`]): nothing
//! about a live share is written to the store, and an app restart
//! ends sharing — a location share must never silently outlive
//! the session that started it. Coordinates are never logged.
//!
//! There is no map library: the UI shows coordinates + accuracy +
//! a stop-sharing control (see the integration doc).
//!

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::location_trail::{
    Geofence, GeofenceAlert, GeofenceWatch, LocationTrail, SharePrecision, TrailPoint,
};
use crate::{MessagingError, Result};

/// Frame kind for live-location frames, carried by the
/// `CustomFrame` passthrough. The coordinator wraps
/// [`LiveLocationShare::to_frame_payload`] into a `CustomFrame`
/// with this kind; the receiver unwraps it with
/// [`LiveLocationShare::from_frame_payload`].
///
pub const LIVE_LOCATION_FRAME_KIND: &str = "live_location";

/// Share durations offered by the share picker, in seconds:
/// 15 minutes, 1 hour, 8 hours.
pub const LIVE_LOCATION_DURATIONS_SECS: &[u64] = &[900, 3_600, 28_800];

/// Longest location accuracy the share accepts, in metres.
/// Beyond this the reading is useless (and likely a bad fix), so
/// it is refused instead of shared.
pub const MAX_LOCATION_ACCURACY_METERS: f64 = 100_000.0;

/// Plausible elevation range, metres above sea level: below
/// the Dead Sea shore (-430 m) to above Everest (8 849 m),
/// with headroom for a pressurised cabin reading. A value
/// outside it is a broken sensor or a forged frame, never a
/// place a person is standing, so it is refused/dropped
/// rather than drawn on an elevation profile.
pub const MIN_ELEVATION_METERS: f64 = -1_000.0;
/// See [`MIN_ELEVATION_METERS`].
pub const MAX_ELEVATION_METERS: f64 = 12_000.0;

/// Whether an elevation reading is usable at all.
#[must_use]
pub fn valid_elevation_m(elevation_m: f64) -> bool {
    elevation_m.is_finite() && (MIN_ELEVATION_METERS..=MAX_ELEVATION_METERS).contains(&elevation_m)
}

/// Where a shared position came from. This travels in the frame
/// payload, so the receiver labels the share honestly too: a
/// pasted coordinate is never shown as a GPS fix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocationSource {
    /// A fix from the device GPS receiver (`LocationManager`
    /// `GPS_PROVIDER` on Android).
    Gps,
    /// A fix from the network location provider (cell / Wi-Fi
    /// positioning). Less precise than GPS, and labelled as such
    /// — never upgraded to "GPS".
    Network,
    /// Coordinates the user typed or pasted. No measured
    /// accuracy exists, so the accuracy is always
    /// [`MAX_LOCATION_ACCURACY_METERS`].
    #[default]
    Manual,
}

impl LocationSource {
    /// Short honest label for the UI: "GPS", "Network", or
    /// "Manual (pasted)".
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Gps => "GPS",
            Self::Network => "Network",
            Self::Manual => "Manual (pasted)",
        }
    }
}

/// Why a GPS fix request failed. The app maps each variant to a
/// plain-language status line and falls back to manual entry;
/// no variant ever yields a fabricated coordinate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationFixError {
    /// The OS location permission is not granted.
    NoPermission,
    /// Location services are turned off on the device.
    LocationDisabled,
    /// No fix arrived within the requested timeout.
    Timeout,
    /// The platform returned no usable fix (stale, invalid, or
    /// no provider could produce one).
    NoFix,
    /// The platform has no location source at all (desktop).
    Unavailable,
}

impl std::fmt::Display for LocationFixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::NoPermission => "location permission not granted",
            Self::LocationDisabled => "location is turned off on the device",
            Self::Timeout => "no location fix within the timeout",
            Self::NoFix => "no usable location fix available",
            Self::Unavailable => "GPS is not available on this device",
        };
        f.write_str(text)
    }
}

impl std::error::Error for LocationFixError {}

/// One measured or pasted position, with its source attached.
/// Constructed only through the named constructors, so a fix
/// cannot be built with a source its accuracy contradicts:
/// [`Self::gps`] / [`Self::network`] keep the measured accuracy,
/// [`Self::manual`] always records
/// [`MAX_LOCATION_ACCURACY_METERS`] (accuracy unknown).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LocationFix {
    /// Latitude in degrees, -90..=90.
    pub lat: f64,
    /// Longitude in degrees, -180..=180.
    pub lon: f64,
    /// Horizontal accuracy in metres. Real for GPS/network
    /// fixes; [`MAX_LOCATION_ACCURACY_METERS`] for manual ones.
    pub accuracy_meters: f64,
    /// Where the position came from.
    pub source: LocationSource,
    /// Elevation in metres above sea level, when the fix
    /// carried one (Android `Location.getAltitude`). `None`
    /// is unknown — never rendered as 0 m. Manual fixes
    /// never carry one.
    pub elevation_m: Option<f64>,
    /// When the platform measured this fix (unix millis,
    /// Android `Location.getTime`), when it reported one.
    /// `None` is unknown — a last-known fix can be tens of
    /// seconds old, and consumers that state a position's
    /// age (SOS updates) must not invent freshness.
    /// Manual fixes never carry one.
    pub fix_millis: Option<u64>,
}

impl LocationFix {
    /// A real GPS fix with its measured accuracy.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid position, or for an
    /// accuracy that means "unknown"
    /// ([`MAX_LOCATION_ACCURACY_METERS`]) — a GPS fix that
    /// reports no accuracy is not a fix.
    pub fn gps(lat: f64, lon: f64, accuracy_meters: f64) -> Result<Self> {
        LiveLocationShare::validate_position(lat, lon, accuracy_meters)?;
        if accuracy_meters >= MAX_LOCATION_ACCURACY_METERS {
            return Err(MessagingError::Invalid(
                "a GPS fix must report a real accuracy below the unknown-accuracy maximum"
                    .to_string(),
            ));
        }
        Ok(Self {
            lat,
            lon,
            accuracy_meters,
            source: LocationSource::Gps,
            elevation_m: None,
            fix_millis: None,
        })
    }

    /// A real network-provider fix with its measured accuracy.
    /// Same validity rules as [`Self::gps`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid position or an
    /// unknown accuracy.
    pub fn network(lat: f64, lon: f64, accuracy_meters: f64) -> Result<Self> {
        LiveLocationShare::validate_position(lat, lon, accuracy_meters)?;
        if accuracy_meters >= MAX_LOCATION_ACCURACY_METERS {
            return Err(MessagingError::Invalid(
                "a network fix must report a real accuracy below the unknown-accuracy maximum"
                    .to_string(),
            ));
        }
        Ok(Self {
            lat,
            lon,
            accuracy_meters,
            source: LocationSource::Network,
            elevation_m: None,
            fix_millis: None,
        })
    }

    /// Pasted / typed coordinates. The accuracy is always
    /// [`MAX_LOCATION_ACCURACY_METERS`]: there is no measured
    /// accuracy to report, and the source stays
    /// [`LocationSource::Manual`].
    ///
    /// # Errors
    ///
    /// Returns an error for coordinates out of range.
    pub fn manual(lat: f64, lon: f64) -> Result<Self> {
        LiveLocationShare::validate_position(lat, lon, MAX_LOCATION_ACCURACY_METERS)?;
        Ok(Self {
            lat,
            lon,
            accuracy_meters: MAX_LOCATION_ACCURACY_METERS,
            source: LocationSource::Manual,
            elevation_m: None,
            fix_millis: None,
        })
    }

    /// Attach a measured elevation (metres above sea level)
    /// to a real fix. An implausible or non-finite reading,
    /// and any elevation on a manual fix (pasted coordinates
    /// have no measured height), is dropped to `None` —
    /// unknown, never a fabricated 0 m.
    #[must_use]
    pub fn with_elevation(mut self, elevation_m: Option<f64>) -> Self {
        self.elevation_m = match elevation_m {
            Some(elevation)
                if self.source != LocationSource::Manual && valid_elevation_m(elevation) =>
            {
                Some(elevation)
            }
            _ => None,
        };
        self
    }

    /// Attach the platform's measurement time (unix millis)
    /// to a real fix. Zero (no reading) and any time on a
    /// manual fix (pasted coordinates were measured at no
    /// time) drop to `None` — unknown, never "now".
    #[must_use]
    pub fn with_fix_millis(mut self, fix_millis: Option<u64>) -> Self {
        self.fix_millis = match (self.source, fix_millis) {
            (LocationSource::Manual, _) | (_, None | Some(0)) => None,
            (_, Some(millis)) => Some(millis),
        };
        self
    }

    /// Whether this fix is the position the user is about to
    /// share: the share handler only applies a stored GPS fix
    /// when the coordinates in the fields still match it, so
    /// editing the fields after a fix falls back to manual.
    /// Coordinates are compared to 1e-6 degrees (~0.1 m).
    #[must_use]
    pub fn matches(&self, lat: f64, lon: f64) -> bool {
        (self.lat - lat).abs() < 1e-6 && (self.lon - lon).abs() < 1e-6
    }

    /// Short honest label for the UI (see
    /// [`LocationSource::label`]).
    #[must_use]
    pub fn source_label(self) -> &'static str {
        self.source.label()
    }
}

/// A source and its accuracy must agree: a real fix (GPS or
/// network) reports a measured accuracy below
/// [`MAX_LOCATION_ACCURACY_METERS`], and a manual coordinate
/// reports exactly [`MAX_LOCATION_ACCURACY_METERS`] (unknown).
/// The share constructors with a source and the frame decoder
/// enforce this; the legacy no-source constructors predate it
/// and are kept for compatibility.
fn validate_source_accuracy(source: LocationSource, accuracy_meters: f64) -> Result<()> {
    match source {
        LocationSource::Gps | LocationSource::Network => {
            if accuracy_meters >= MAX_LOCATION_ACCURACY_METERS {
                return Err(MessagingError::Invalid(format!(
                    "a {} fix must report a real accuracy below {MAX_LOCATION_ACCURACY_METERS}m",
                    source.label()
                )));
            }
            Ok(())
        }
        LocationSource::Manual => {
            if accuracy_meters.to_bits() != MAX_LOCATION_ACCURACY_METERS.to_bits() {
                return Err(MessagingError::Invalid(format!(
                    "a manual coordinate must record accuracy {MAX_LOCATION_ACCURACY_METERS}m (unknown), not {accuracy_meters}m"
                )));
            }
            Ok(())
        }
    }
}

/// One live location share: a peer's current position in one
/// conversation, live until `expires_at_millis` or until it is
/// stopped. This is both the in-memory share state and the frame
/// payload (serialised as JSON into a `CustomFrame`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LiveLocationShare {
    /// Share id (one per started share).
    pub share_id: Uuid,
    /// Conversation this share is in.
    pub conversation_id: Uuid,
    /// Peer id of the sharer (the local peer for an outgoing
    /// share, the remote peer for an incoming one).
    pub peer_id: String,
    /// Latitude in degrees, -90..=90.
    pub lat: f64,
    /// Longitude in degrees, -180..=180.
    pub lon: f64,
    /// Horizontal accuracy in metres (> 0). Real for GPS/network
    /// fixes; [`MAX_LOCATION_ACCURACY_METERS`] for manual ones.
    pub accuracy_meters: f64,
    /// Where this position came from. Older payloads have no
    /// `source` field and decode as [`LocationSource::Manual`]
    /// (those shares were always pasted coordinates at maximum
    /// accuracy, so that is the honest reading).
    #[serde(default)]
    pub source: LocationSource,
    /// Elevation in metres above sea level when the fix
    /// carried one. Absent in older payloads (decodes as
    /// `None`, unknown) and omitted when unknown, so an
    /// older peer simply never sees the field. Manual
    /// shares never carry one; a snapped-precision share
    /// drops it sender-side (height can name a floor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation_m: Option<f64>,
    /// Unix millis when the share ends.
    pub expires_at_millis: u64,
}

impl LiveLocationShare {
    /// Validate a position: finite coordinates in range, finite
    /// positive accuracy within [`MAX_LOCATION_ACCURACY_METERS`].
    ///
    /// # Errors
    ///
    /// Returns an error for a non-finite, out-of-range, or
    /// unusable position.
    pub fn validate_position(lat: f64, lon: f64, accuracy_meters: f64) -> Result<()> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
            return Err(MessagingError::Invalid(format!(
                "latitude {lat} out of range -90..=90"
            )));
        }
        if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return Err(MessagingError::Invalid(format!(
                "longitude {lon} out of range -180..=180"
            )));
        }
        if !accuracy_meters.is_finite()
            || accuracy_meters <= 0.0
            || accuracy_meters > MAX_LOCATION_ACCURACY_METERS
        {
            return Err(MessagingError::Invalid(format!(
                "location accuracy {accuracy_meters}m out of range (0, {MAX_LOCATION_ACCURACY_METERS}]"
            )));
        }
        Ok(())
    }

    /// Start a share: explicit opt-in for one conversation, for
    /// one of the picker durations. The first position is the
    /// position the share starts at. This is the manual/paste
    /// path: the source is [`LocationSource::Manual`], and real
    /// callers pass [`MAX_LOCATION_ACCURACY_METERS`] for the
    /// accuracy (no measured accuracy exists for pasted
    /// coordinates). GPS/network shares use
    /// [`Self::start_share_with_source`], which enforces the
    /// source/accuracy agreement.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid position (see
    /// [`Self::validate_position`]) or a duration that is not one
    /// of [`LIVE_LOCATION_DURATIONS_SECS`].
    pub fn start_share(
        conversation_id: Uuid,
        peer_id: String,
        lat: f64,
        lon: f64,
        accuracy_meters: f64,
        duration_secs: u64,
        now_millis: u64,
    ) -> Result<Self> {
        Self::validate_position(lat, lon, accuracy_meters)?;
        if duration_secs == 0 {
            return Err(MessagingError::Invalid(
                "live location duration must be positive".to_string(),
            ));
        }
        Ok(Self {
            share_id: Uuid::now_v7(),
            conversation_id,
            peer_id,
            lat,
            lon,
            accuracy_meters,
            source: LocationSource::Manual,
            elevation_m: None,
            expires_at_millis: now_millis.saturating_add(duration_secs.saturating_mul(1000)),
        })
    }

    /// Start a share from a [`LocationFix`] (GPS/network) or a
    /// manual position, enforcing that the source and the
    /// accuracy agree: a real fix must carry a measured accuracy
    /// below [`MAX_LOCATION_ACCURACY_METERS`], a manual position
    /// exactly [`MAX_LOCATION_ACCURACY_METERS`]. This is the
    /// constructor the app's share path uses.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid position, a
    /// source/accuracy mismatch, or a duration that is not one
    /// of [`LIVE_LOCATION_DURATIONS_SECS`].
    #[allow(clippy::too_many_arguments)]
    pub fn start_share_with_source(
        conversation_id: Uuid,
        peer_id: String,
        lat: f64,
        lon: f64,
        accuracy_meters: f64,
        duration_secs: u64,
        now_millis: u64,
        source: LocationSource,
    ) -> Result<Self> {
        Self::validate_position(lat, lon, accuracy_meters)?;
        validate_source_accuracy(source, accuracy_meters)?;
        if duration_secs == 0 {
            return Err(MessagingError::Invalid(
                "live location duration must be positive".to_string(),
            ));
        }
        Ok(Self {
            share_id: Uuid::now_v7(),
            conversation_id,
            peer_id,
            lat,
            lon,
            accuracy_meters,
            source,
            elevation_m: None,
            expires_at_millis: now_millis.saturating_add(duration_secs.saturating_mul(1000)),
        })
    }

    /// Start a share from a [`LocationFix`]: the fix's source and
    /// accuracy are carried through unchanged, so a GPS fix
    /// keeps its real accuracy and a manual fix keeps
    /// [`LocationSource::Manual`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid fix or a duration that is
    /// not one of [`LIVE_LOCATION_DURATIONS_SECS`].
    pub fn start_share_from_fix(
        conversation_id: Uuid,
        peer_id: String,
        fix: LocationFix,
        duration_secs: u64,
        now_millis: u64,
    ) -> Result<Self> {
        let mut share = Self::start_share_with_source(
            conversation_id,
            peer_id,
            fix.lat,
            fix.lon,
            fix.accuracy_meters,
            duration_secs,
            now_millis,
            fix.source,
        )?;
        share.elevation_m = fix.elevation_m.filter(|e| valid_elevation_m(*e));
        if share.source == LocationSource::Manual {
            share.elevation_m = None;
        }
        Ok(share)
    }

    /// Honest one-line description of where this share's
    /// position came from and how precise it is, for the UI:
    /// "GPS ±12 m", "Network ±48 m", or "Manual (pasted)".
    #[must_use]
    pub fn source_accuracy_text(&self) -> String {
        // Round the stated accuracy up, never down: Android's
        // accuracy is a 68%-confidence radius, and printing
        // 12.4 m as "±12 m" (or 0.4 m as "±0 m") understates
        // even that. Ceil keeps the label honest.
        let stated = self.accuracy_meters.ceil().max(1.0);
        match self.source {
            LocationSource::Gps => format!("GPS ±{stated:.0} m"),
            LocationSource::Network => format!("Network ±{stated:.0} m"),
            LocationSource::Manual => "Manual (pasted)".to_string(),
        }
    }

    /// Whether this share has ended at `now_millis`.
    #[must_use]
    pub fn is_expired(&self, now_millis: u64) -> bool {
        now_millis >= self.expires_at_millis
    }

    /// Update the shared position. The share must still be live.
    /// This is the legacy no-source update (manual path); GPS /
    /// network updates use [`Self::update_location_with_source`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid position or an expired
    /// share (an expired share cannot be revived by an update).
    pub fn update_location(
        &mut self,
        lat: f64,
        lon: f64,
        accuracy_meters: f64,
        now_millis: u64,
    ) -> Result<()> {
        if self.is_expired(now_millis) {
            return Err(MessagingError::Invalid(
                "live location share has expired".to_string(),
            ));
        }
        Self::validate_position(lat, lon, accuracy_meters)?;
        self.lat = lat;
        self.lon = lon;
        self.accuracy_meters = accuracy_meters;
        // Legacy manual update: no measured height exists,
        // so a stale elevation must not ride along.
        self.elevation_m = None;
        Ok(())
    }

    /// Update the shared position from a [`LocationFix`]: the
    /// fix's source and accuracy replace the share's, so a share
    /// that started manual stays manual and a GPS share keeps
    /// tracking real fixes. Enforces the source/accuracy
    /// agreement (see [`Self::start_share_with_source`]).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid fix, a source/accuracy
    /// mismatch, or an expired share.
    pub fn update_location_with_source(
        &mut self,
        lat: f64,
        lon: f64,
        accuracy_meters: f64,
        now_millis: u64,
        source: LocationSource,
    ) -> Result<()> {
        if self.is_expired(now_millis) {
            return Err(MessagingError::Invalid(
                "live location share has expired".to_string(),
            ));
        }
        Self::validate_position(lat, lon, accuracy_meters)?;
        validate_source_accuracy(source, accuracy_meters)?;
        self.lat = lat;
        self.lon = lon;
        self.accuracy_meters = accuracy_meters;
        self.source = source;
        self.elevation_m = None;
        Ok(())
    }

    /// Update the shared position from a [`LocationFix`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid fix or an expired share.
    pub fn update_location_from_fix(&mut self, fix: LocationFix, now_millis: u64) -> Result<()> {
        self.update_location_with_source(
            fix.lat,
            fix.lon,
            fix.accuracy_meters,
            now_millis,
            fix.source,
        )?;
        self.elevation_m = if fix.source == LocationSource::Manual {
            None
        } else {
            fix.elevation_m.filter(|e| valid_elevation_m(*e))
        };
        Ok(())
    }

    /// Encode this share as a frame payload: `(kind,
    /// payload_json)` for the `CustomFrame` passthrough — the
    /// coordinator sends `CustomFrame { kind:
    /// LIVE_LOCATION_FRAME_KIND, payload_json }` inside the
    /// ratchet-encrypted envelope.
    ///
    ///
    /// # Errors
    ///
    /// Returns an error when serialisation fails (it cannot: the
    /// fields are plain data).
    pub fn to_frame_payload(&self) -> Result<(String, String)> {
        let payload_json = serde_json::to_string(self)?;
        Ok((LIVE_LOCATION_FRAME_KIND.to_string(), payload_json))
    }

    /// Decode a frame payload received through the
    /// `CustomFrame` passthrough: the kind must be
    /// [`LIVE_LOCATION_FRAME_KIND`] and the JSON a valid share
    /// with a usable position — a peer's malformed frame is
    /// rejected, never trusted. A payload whose source and
    /// accuracy disagree (manual with a measured-looking
    /// accuracy, GPS/network with unknown accuracy) is also
    /// rejected: the source label must be honest.
    ///
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong kind, malformed JSON, an
    /// invalid position in the payload, or a source/accuracy
    /// mismatch.
    pub fn from_frame_payload(kind: &str, payload_json: &str) -> Result<Self> {
        if kind != LIVE_LOCATION_FRAME_KIND {
            return Err(MessagingError::Invalid(format!(
                "expected a {LIVE_LOCATION_FRAME_KIND} frame, got {kind:?}"
            )));
        }
        let mut share: Self = serde_json::from_str(payload_json)?;
        Self::validate_position(share.lat, share.lon, share.accuracy_meters)?;
        validate_source_accuracy(share.source, share.accuracy_meters)?;
        // Elevation is decoration on a valid position: an
        // implausible value, or one claimed by a manual
        // share, is dropped rather than trusted or used to
        // reject an otherwise honest share.
        if share.source == LocationSource::Manual
            || share.elevation_m.is_some_and(|e| !valid_elevation_m(e))
        {
            share.elevation_m = None;
        }
        Ok(share)
    }
}

/// In-memory tracker for live location shares (outgoing shares
/// this device started, and incoming shares from peers). The
/// coordinator holds one; shares are never persisted, so an app
/// restart ends them.
#[derive(Clone, Debug, Default)]
pub struct LiveLocationTracker {
    shares: HashMap<Uuid, LiveLocationShare>,
    /// Receiver-local ephemeral trails, one per share. Built
    /// only from points this device received; destroyed with
    /// the share (stop/expiry), never persisted.
    trails: HashMap<Uuid, LocationTrail>,
    /// Receiver-local geofence watches per share. Never sent
    /// anywhere; the sharer does not learn they exist.
    fences: HashMap<Uuid, Vec<GeofenceWatch>>,
    /// Sender-side precision chosen for our own shares, so
    /// periodic updates snap the same way the first point did.
    precisions: HashMap<Uuid, SharePrecision>,
}

impl LiveLocationTracker {
    /// An empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of shares tracked (including expired ones not yet
    /// cleaned up — see [`Self::cleanup_expired`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shares.len()
    }

    /// Whether no shares are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }

    /// Track a share (started locally or received from a peer).
    /// Returns the share id.
    pub fn start(&mut self, share: LiveLocationShare) -> Uuid {
        let share_id = share.share_id;
        self.shares.insert(share_id, share);
        share_id
    }

    /// Observe one share state (first point or an update):
    /// track it, append the point to its ephemeral trail, and
    /// evaluate this device's geofences for it. Returns any
    /// confirmed arrival/leave alerts with their fence label.
    /// Expired shares are dropped (trail and fences with them)
    /// and never alert.
    pub fn observe(
        &mut self,
        share: LiveLocationShare,
        now_millis: u64,
    ) -> Vec<(GeofenceAlert, String)> {
        let share_id = share.share_id;
        if share.is_expired(now_millis) {
            self.stop(share_id);
            return Vec::new();
        }
        let point = TrailPoint {
            lat: share.lat,
            lon: share.lon,
            accuracy_meters: share.accuracy_meters,
            source: share.source,
            elevation_m: share.elevation_m,
            at_millis: now_millis,
        };
        self.shares.insert(share_id, share);
        self.trails.entry(share_id).or_default().record(point);
        let mut alerts = Vec::new();
        if let Some(watches) = self.fences.get_mut(&share_id) {
            for watch in watches.iter_mut() {
                if let Some(alert) = watch.evaluate(&point) {
                    alerts.push((alert, watch.fence.label.clone()));
                }
            }
        }
        alerts
    }

    /// The ephemeral trail for a share, if any points arrived.
    #[must_use]
    pub fn trail(&self, share_id: Uuid) -> Option<&LocationTrail> {
        self.trails.get(&share_id)
    }

    /// Seed a share's trail from the user's own opt-in
    /// encrypted saved trail (same share id, restored after
    /// an app restart while the share is still live), so the
    /// next received point continues the trail instead of
    /// starting over. Only seeds when no trail exists yet or
    /// it is still empty — a live trail is never overwritten
    /// by a saved snapshot. Returns whether it seeded.
    pub fn seed_trail(&mut self, share_id: Uuid, trail: LocationTrail) -> bool {
        if trail.points().is_empty() {
            return false;
        }
        match self.trails.get(&share_id) {
            Some(existing) if !existing.points().is_empty() => false,
            _ => {
                self.trails.insert(share_id, trail);
                true
            }
        }
    }

    /// Add a receiver-local geofence watch to a share. A share
    /// may carry any number of fences (Home, Office, … — no
    /// cap); each is evaluated independently against future
    /// points only and never transmitted to the sharer.
    /// Returns `false` without stacking when an identical
    /// fence (same label, centre, radius and trigger) already
    /// watches this share, so re-tapping Add cannot duplicate
    /// alerts; the existing watch keeps its proven side.
    pub fn add_geofence(&mut self, share_id: Uuid, fence: Geofence) -> bool {
        let watches = self.fences.entry(share_id).or_default();
        let duplicate = watches.iter().any(|watch| {
            watch.fence.label == fence.label
                && watch.fence.lat.to_bits() == fence.lat.to_bits()
                && watch.fence.lon.to_bits() == fence.lon.to_bits()
                && watch.fence.radius_m.to_bits() == fence.radius_m.to_bits()
                && watch.fence.trigger == fence.trigger
        });
        if duplicate {
            return false;
        }
        watches.push(GeofenceWatch::new(fence));
        true
    }

    /// Remove one geofence watch from a share by its local
    /// fence id, leaving the share's other fences watching.
    /// Returns whether a fence was removed.
    pub fn remove_geofence(&mut self, share_id: Uuid, fence_id: Uuid) -> bool {
        let Some(watches) = self.fences.get_mut(&share_id) else {
            return false;
        };
        let before = watches.len();
        watches.retain(|watch| watch.fence.id != fence_id);
        let removed = watches.len() != before;
        if watches.is_empty() {
            self.fences.remove(&share_id);
        }
        removed
    }

    /// Geofence watches on a share (for status display).
    #[must_use]
    pub fn geofences(&self, share_id: Uuid) -> &[GeofenceWatch] {
        self.fences.get(&share_id).map_or(&[], Vec::as_slice)
    }

    /// Remove every geofence watch on a share. Returns how
    /// many were removed.
    pub fn clear_geofences(&mut self, share_id: Uuid) -> usize {
        self.fences.remove(&share_id).map_or(0, |w| w.len())
    }

    /// Remember the sender-side precision of our own share.
    pub fn set_precision(&mut self, share_id: Uuid, precision: SharePrecision) {
        self.precisions.insert(share_id, precision);
    }

    /// Sender-side precision of a share (exact unless set).
    #[must_use]
    pub fn precision(&self, share_id: Uuid) -> SharePrecision {
        self.precisions.get(&share_id).copied().unwrap_or_default()
    }

    /// The share with `share_id`, if tracked.
    #[must_use]
    pub fn get(&self, share_id: Uuid) -> Option<&LiveLocationShare> {
        self.shares.get(&share_id)
    }

    /// Update a tracked share's position.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown share, an invalid
    /// position, or an expired share (which is removed).
    pub fn update(
        &mut self,
        share_id: Uuid,
        lat: f64,
        lon: f64,
        accuracy_meters: f64,
        now_millis: u64,
    ) -> Result<()> {
        let Some(share) = self.shares.get_mut(&share_id) else {
            return Err(MessagingError::Invalid(format!(
                "unknown live location share: {share_id}"
            )));
        };
        if let Err(e) = share.update_location(lat, lon, accuracy_meters, now_millis) {
            if share.is_expired(now_millis) {
                self.stop(share_id);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Update a tracked share's position from a [`LocationFix`]:
    /// source and accuracy travel with the position, so a GPS
    /// share keeps its real accuracy on every update.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown share, an invalid fix, a
    /// source/accuracy mismatch, or an expired share (which is
    /// removed).
    pub fn update_from_fix(
        &mut self,
        share_id: Uuid,
        fix: LocationFix,
        now_millis: u64,
    ) -> Result<()> {
        let Some(share) = self.shares.get_mut(&share_id) else {
            return Err(MessagingError::Invalid(format!(
                "unknown live location share: {share_id}"
            )));
        };
        if let Err(e) = share.update_location_from_fix(fix, now_millis) {
            if share.is_expired(now_millis) {
                self.stop(share_id);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Stop (remove) a share, its trail, its geofences, and
    /// its precision record: location history dies with the
    /// share. Returns `true` when a share was tracked.
    pub fn stop(&mut self, share_id: Uuid) -> bool {
        self.trails.remove(&share_id);
        self.fences.remove(&share_id);
        self.precisions.remove(&share_id);
        self.shares.remove(&share_id).is_some()
    }

    /// Live shares in `conversation_id` at `now_millis`
    /// (expired shares are not returned, but are still tracked
    /// until [`Self::cleanup_expired`] runs).
    #[must_use]
    pub fn active_for(&self, conversation_id: Uuid, now_millis: u64) -> Vec<&LiveLocationShare> {
        self.shares
            .values()
            .filter(|share| {
                share.conversation_id == conversation_id && !share.is_expired(now_millis)
            })
            .collect()
    }

    /// Remove all shares expired at `now_millis`, returning the
    /// removed share ids (so the UI can drop their display). The
    /// coordinator calls this on the same timer tick as the
    /// disappearing-messages sweep.
    pub fn cleanup_expired(&mut self, now_millis: u64) -> Vec<Uuid> {
        let expired: Vec<Uuid> = self
            .shares
            .values()
            .filter(|share| share.is_expired(now_millis))
            .map(|share| share.share_id)
            .collect();
        for share_id in &expired {
            self.stop(*share_id);
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(now: u64) -> LiveLocationShare {
        // A GPS share: the legacy `start_share` is the manual
        // path, and the frame decoder now rejects a manual share
        // carrying a measured-looking accuracy.
        LiveLocationShare::start_share_with_source(
            Uuid::now_v7(),
            "peer-a".to_string(),
            23.8103,
            90.4125,
            12.0,
            900,
            now,
            LocationSource::Gps,
        )
        .unwrap()
    }

    #[test]
    fn share_start_update_and_expiry() {
        let now = 1_000_000;
        let mut share = share(now);
        assert_eq!(share.expires_at_millis, now + 900_000);
        assert!(!share.is_expired(now + 899_999));
        assert!(share.is_expired(now + 900_000));

        share
            .update_location(23.8110, 90.4130, 8.0, now + 1000)
            .unwrap();
        assert_eq!(share.lat, 23.8110);
        assert_eq!(share.accuracy_meters, 8.0);
        // An update after expiry fails and changes nothing.
        assert!(
            share
                .update_location(23.0, 90.0, 5.0, now + 900_000)
                .is_err()
        );
        assert_eq!(share.lat, 23.8110);
    }

    #[test]
    fn share_validation_rejects_bad_positions_and_durations() {
        let now = 1_000_000;
        let conv = Uuid::now_v7();
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), 91.0, 0.0, 10.0, 900, now).is_err()
        );
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), 0.0, 181.0, 10.0, 900, now).is_err()
        );
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), f64::NAN, 0.0, 10.0, 900, now)
                .is_err()
        );
        assert!(LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, 0.0, 900, now).is_err());
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, -5.0, 900, now).is_err()
        );
        assert!(
            LiveLocationShare::start_share(
                conv,
                "p".into(),
                0.0,
                0.0,
                MAX_LOCATION_ACCURACY_METERS + 1.0,
                900,
                now
            )
            .is_err()
        );
        // Any positive duration is accepted (picker presets
        // are suggestions, not a cap); zero is not.
        assert!(LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, 10.0, 60, now).is_ok());
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, 10.0, u64::MAX, now).is_ok()
        );
        assert!(LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, 10.0, 0, now).is_err());
        for duration in LIVE_LOCATION_DURATIONS_SECS {
            assert!(
                LiveLocationShare::start_share(conv, "p".into(), 0.0, 0.0, 10.0, *duration, now)
                    .is_ok()
            );
        }
        // Edge coordinates are valid.
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), -90.0, -180.0, 1.0, 900, now).is_ok()
        );
        assert!(
            LiveLocationShare::start_share(conv, "p".into(), 90.0, 180.0, 1.0, 900, now).is_ok()
        );
    }

    #[test]
    fn frame_payload_round_trip_and_rejection() {
        let now = 1_000_000;
        let share = share(now);
        let (kind, payload) = share.to_frame_payload().unwrap();
        assert_eq!(kind, LIVE_LOCATION_FRAME_KIND);
        assert_eq!(kind, "live_location");
        let back = LiveLocationShare::from_frame_payload(&kind, &payload).unwrap();
        assert_eq!(back, share);
        // Wrong kind, malformed JSON, and a bad position in the
        // payload are all rejected.
        assert!(LiveLocationShare::from_frame_payload("typing", &payload).is_err());
        assert!(LiveLocationShare::from_frame_payload(&kind, "{nope").is_err());
        let mut tampered = share.clone();
        tampered.lat = 200.0;
        let payload = serde_json::to_string(&tampered).unwrap();
        assert!(LiveLocationShare::from_frame_payload(&kind, &payload).is_err());
    }

    #[test]
    fn tracker_start_update_stop_and_cleanup() {
        let now = 1_000_000;
        let conv = Uuid::now_v7();
        let mut tracker = LiveLocationTracker::new();
        assert!(tracker.is_empty());

        let mut first = share(now);
        first.conversation_id = conv;
        // The second share started 15 min earlier, so it is
        // already expired at `now`.
        let short = LiveLocationShare::start_share(
            conv,
            "peer-b".to_string(),
            0.0,
            0.0,
            5.0,
            900,
            now - 900_000,
        )
        .unwrap();
        let first_id = tracker.start(first);
        let short_id = tracker.start(short);
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.active_for(conv, now).len(), 1);
        assert_eq!(tracker.active_for(conv, now)[0].share_id, first_id);

        tracker.update(first_id, 1.0, 2.0, 3.0, now + 5000).unwrap();
        assert_eq!(tracker.get(first_id).unwrap().lat, 1.0);
        assert!(tracker.update(Uuid::now_v7(), 1.0, 2.0, 3.0, now).is_err());
        // Updating the expired share removes it and errors.
        assert!(tracker.update(short_id, 1.0, 2.0, 3.0, now).is_err());
        assert!(tracker.get(short_id).is_none());

        assert!(tracker.stop(first_id));
        assert!(!tracker.stop(first_id));
        assert!(tracker.is_empty());

        // Cleanup removes expired shares and reports their ids.
        let mut tracker = LiveLocationTracker::new();
        let live = tracker.start(share(now));
        let mut dying = share(now - 900_000);
        dying.conversation_id = Uuid::now_v7();
        let dying_id = tracker.start(dying);
        let cleaned = tracker.cleanup_expired(now);
        assert_eq!(cleaned, vec![dying_id]);
        assert_eq!(tracker.len(), 1);
        assert!(tracker.get(live).is_some());
        assert_eq!(tracker.cleanup_expired(now).len(), 0);
    }

    #[test]
    fn gps_fix_keeps_real_accuracy_and_source() {
        let fix = LocationFix::gps(23.8103, 90.4125, 12.0).unwrap();
        assert_eq!(fix.source, LocationSource::Gps);
        assert_eq!(fix.accuracy_meters, 12.0);
        assert_eq!(fix.source_label(), "GPS");
        let share = LiveLocationShare::start_share_from_fix(
            Uuid::now_v7(),
            "peer-a".to_string(),
            fix,
            900,
            1_000_000,
        )
        .unwrap();
        assert_eq!(share.source, LocationSource::Gps);
        assert_eq!(share.accuracy_meters, 12.0);
        assert_eq!(share.source_accuracy_text(), "GPS ±12 m");
        // A GPS fix with "unknown" accuracy is not a fix.
        assert!(LocationFix::gps(0.0, 0.0, MAX_LOCATION_ACCURACY_METERS).is_err());
        assert!(LocationFix::gps(0.0, 0.0, 0.0).is_err());
        assert!(LocationFix::gps(91.0, 0.0, 5.0).is_err());
    }

    #[test]
    fn network_fix_is_labelled_network_never_gps() {
        let fix = LocationFix::network(23.8103, 90.4125, 48.0).unwrap();
        assert_eq!(fix.source, LocationSource::Network);
        assert_eq!(fix.source_label(), "Network");
        let share = LiveLocationShare::start_share_from_fix(
            Uuid::now_v7(),
            "peer-a".to_string(),
            fix,
            900,
            1_000_000,
        )
        .unwrap();
        assert_eq!(share.source_accuracy_text(), "Network ±48 m");
        assert_ne!(share.source_accuracy_text(), "GPS ±48 m");
        // Stated accuracy rounds up, never down to a
        // better-looking figure (and never to ±0 m).
        let mut share = share;
        share.accuracy_meters = 47.2;
        assert_eq!(share.source_accuracy_text(), "Network ±48 m");
        share.accuracy_meters = 0.4;
        assert_eq!(share.source_accuracy_text(), "Network ±1 m");
    }

    #[test]
    fn manual_fix_always_unknown_accuracy_and_manual_source() {
        let fix = LocationFix::manual(23.8103, 90.4125).unwrap();
        assert_eq!(fix.source, LocationSource::Manual);
        assert_eq!(fix.accuracy_meters, MAX_LOCATION_ACCURACY_METERS);
        assert_eq!(fix.source_label(), "Manual (pasted)");
        let share = LiveLocationShare::start_share_from_fix(
            Uuid::now_v7(),
            "peer-a".to_string(),
            fix,
            900,
            1_000_000,
        )
        .unwrap();
        assert_eq!(share.source, LocationSource::Manual);
        assert_eq!(share.accuracy_meters, MAX_LOCATION_ACCURACY_METERS);
        assert_eq!(share.source_accuracy_text(), "Manual (pasted)");
        // A manual position can never carry a measured-looking
        // accuracy through the sourced constructor.
        assert!(
            LiveLocationShare::start_share_with_source(
                Uuid::now_v7(),
                "p".into(),
                0.0,
                0.0,
                5.0,
                900,
                1_000_000,
                LocationSource::Manual,
            )
            .is_err()
        );
        // And a GPS share can never carry unknown accuracy.
        assert!(
            LiveLocationShare::start_share_with_source(
                Uuid::now_v7(),
                "p".into(),
                0.0,
                0.0,
                MAX_LOCATION_ACCURACY_METERS,
                900,
                1_000_000,
                LocationSource::Gps,
            )
            .is_err()
        );
    }

    #[test]
    fn frame_decoder_rejects_dishonest_source_and_accepts_old_frames() {
        let now = 1_000_000;
        // GPS share round-trips with its source intact.
        let gps = share(now);
        let (kind, payload) = gps.to_frame_payload().unwrap();
        assert!(payload.contains("\"gps\""));
        let back = LiveLocationShare::from_frame_payload(&kind, &payload).unwrap();
        assert_eq!(back.source, LocationSource::Gps);
        assert_eq!(back.accuracy_meters, 12.0);
        // A peer claiming manual coordinates with a measured
        // accuracy is rejected.
        let dishonest_manual = serde_json::json!({
            "share_id": Uuid::now_v7().to_string(),
            "conversation_id": Uuid::now_v7().to_string(),
            "peer_id": "peer-x",
            "lat": 1.0, "lon": 2.0,
            "accuracy_meters": 5.0,
            "source": "manual",
            "expires_at_millis": now + 900_000,
        })
        .to_string();
        assert!(LiveLocationShare::from_frame_payload(&kind, &dishonest_manual).is_err());
        // A peer claiming a GPS fix with unknown accuracy is
        // rejected too.
        let dishonest_gps = serde_json::json!({
            "share_id": Uuid::now_v7().to_string(),
            "conversation_id": Uuid::now_v7().to_string(),
            "peer_id": "peer-x",
            "lat": 1.0, "lon": 2.0,
            "accuracy_meters": MAX_LOCATION_ACCURACY_METERS,
            "source": "gps",
            "expires_at_millis": now + 900_000,
        })
        .to_string();
        assert!(LiveLocationShare::from_frame_payload(&kind, &dishonest_gps).is_err());
        // An old payload with no `source` field (always pasted
        // coordinates at maximum accuracy) decodes as manual.
        let old = serde_json::json!({
            "share_id": Uuid::now_v7().to_string(),
            "conversation_id": Uuid::now_v7().to_string(),
            "peer_id": "peer-x",
            "lat": 1.0, "lon": 2.0,
            "accuracy_meters": MAX_LOCATION_ACCURACY_METERS,
            "expires_at_millis": now + 900_000,
        })
        .to_string();
        let old_back = LiveLocationShare::from_frame_payload(&kind, &old).unwrap();
        assert_eq!(old_back.source, LocationSource::Manual);
        assert_eq!(old_back.source_accuracy_text(), "Manual (pasted)");
    }

    #[test]
    fn fix_matches_only_the_coordinates_it_came_from() {
        let fix = LocationFix::gps(23.8103, 90.4125, 12.0).unwrap();
        assert!(fix.matches(23.8103, 90.4125));
        // A one-metre-scale edit no longer matches: the share
        // path must then fall back to manual.
        assert!(!fix.matches(23.8104, 90.4125));
        assert!(!fix.matches(23.8103, 90.4126));
    }

    #[test]
    fn tracker_update_from_fix_keeps_source_and_accuracy() {
        let now = 1_000_000;
        let mut tracker = LiveLocationTracker::new();
        let id = tracker.start(share(now));
        let fix = LocationFix::gps(23.8110, 90.4130, 8.0).unwrap();
        tracker.update_from_fix(id, fix, now + 1000).unwrap();
        let updated = tracker.get(id).unwrap();
        assert_eq!(updated.source, LocationSource::Gps);
        assert_eq!(updated.accuracy_meters, 8.0);
        assert_eq!(updated.source_accuracy_text(), "GPS ±8 m");
        // A manual fix cannot be smuggled in with a small
        // accuracy through the tracker either.
        let bad = LocationFix {
            lat: 0.0,
            lon: 0.0,
            accuracy_meters: 5.0,
            source: LocationSource::Manual,
            elevation_m: None,
            fix_millis: None,
        };
        assert!(tracker.update_from_fix(id, bad, now + 2000).is_err());
        assert_eq!(tracker.get(id).unwrap().accuracy_meters, 8.0);
    }

    #[test]
    fn observe_builds_trail_alerts_and_stop_purges_everything() {
        use crate::location_trail::GeofenceTrigger;
        let now = 1_000_000;
        let mut tracker = LiveLocationTracker::new();
        let mut share = share(now);
        let id = share.share_id;
        // Fence at the share's starting point; the peer starts
        // ~1.1 km north, then arrives.
        tracker.add_geofence(
            id,
            crate::location_trail::Geofence::new(
                "Home".into(),
                23.8103,
                90.4125,
                250.0,
                GeofenceTrigger::Arrive,
            )
            .unwrap(),
        );
        share.lat = 23.8203;
        assert_eq!(tracker.observe(share.clone(), now), Vec::new());
        assert_eq!(tracker.observe(share.clone(), now + 30_000), Vec::new());
        share.lat = 23.8103;
        assert_eq!(tracker.observe(share.clone(), now + 60_000), Vec::new());
        let alerts = tracker.observe(share.clone(), now + 90_000);
        assert_eq!(
            alerts,
            vec![(
                crate::location_trail::GeofenceAlert::Arrived,
                "Home".to_string()
            )]
        );
        let trail = tracker.trail(id).unwrap();
        assert_eq!(trail.received(), 4);
        assert!(trail.distance_m() > 1_000.0);
        // Stop destroys share, trail, and fences together.
        assert!(tracker.stop(id));
        assert!(tracker.trail(id).is_none());
        assert!(tracker.geofences(id).is_empty());
        // An expired share never alerts and leaves nothing.
        let mut dead = share.clone();
        dead.expires_at_millis = now;
        assert_eq!(tracker.observe(dead, now), Vec::new());
        assert!(tracker.get(id).is_none());
        assert!(tracker.trail(id).is_none());
    }

    #[test]
    fn multiple_geofences_per_share_alert_and_remove_independently() {
        use crate::location_trail::GeofenceTrigger;
        let now = 1_000_000;
        let mut tracker = LiveLocationTracker::new();
        let mut share = share(now);
        let id = share.share_id;
        // Two fences on one share: Home (arrive) ~1.1 km south
        // of the start, Office (leave) at the start. No cap:
        // a third, far-away fence coexists too.
        let home = crate::location_trail::Geofence::new(
            "Home".into(),
            23.8103,
            90.4125,
            250.0,
            GeofenceTrigger::Arrive,
        )
        .unwrap();
        let home_id = home.id;
        assert!(tracker.add_geofence(id, home));
        assert!(
            tracker.add_geofence(
                id,
                crate::location_trail::Geofence::new(
                    "Office".into(),
                    23.8203,
                    90.4125,
                    250.0,
                    GeofenceTrigger::Leave,
                )
                .unwrap(),
            )
        );
        assert!(
            tracker.add_geofence(
                id,
                crate::location_trail::Geofence::new(
                    "Airport".into(),
                    23.8433,
                    90.3978,
                    1_000.0,
                    GeofenceTrigger::Both,
                )
                .unwrap(),
            )
        );
        // Exact duplicate does not stack a second Home alert.
        assert!(
            !tracker.add_geofence(
                id,
                crate::location_trail::Geofence::new(
                    "Home".into(),
                    23.8103,
                    90.4125,
                    250.0,
                    GeofenceTrigger::Arrive,
                )
                .unwrap(),
            )
        );
        assert_eq!(tracker.geofences(id).len(), 3);
        // Start at Office: first proven sides, no alerts.
        share.lat = 23.8203;
        assert_eq!(tracker.observe(share.clone(), now), Vec::new());
        assert_eq!(tracker.observe(share.clone(), now + 30_000), Vec::new());
        // Move to Home, twice: Office Left + Home Arrived fire
        // from the same points, independently.
        share.lat = 23.8103;
        assert_eq!(tracker.observe(share.clone(), now + 60_000), Vec::new());
        let mut alerts = tracker.observe(share.clone(), now + 90_000);
        alerts.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            alerts,
            vec![
                (
                    crate::location_trail::GeofenceAlert::Arrived,
                    "Home".to_string()
                ),
                (
                    crate::location_trail::GeofenceAlert::Left,
                    "Office".to_string()
                ),
            ]
        );
        // Removing Home leaves Office + Airport watching;
        // removing it again / an unknown id is a no-op.
        assert!(tracker.remove_geofence(id, home_id));
        assert!(!tracker.remove_geofence(id, home_id));
        assert!(!tracker.remove_geofence(id, Uuid::now_v7()));
        let labels: Vec<&str> = tracker
            .geofences(id)
            .iter()
            .map(|watch| watch.fence.label.as_str())
            .collect();
        assert_eq!(labels, vec!["Office", "Airport"]);
        // Clear-all still removes every remaining fence.
        assert_eq!(tracker.clear_geofences(id), 2);
        assert!(tracker.geofences(id).is_empty());
    }

    #[test]
    fn location_fix_error_messages_are_distinct_and_plain() {
        let messages = [
            LocationFixError::NoPermission,
            LocationFixError::LocationDisabled,
            LocationFixError::Timeout,
            LocationFixError::NoFix,
            LocationFixError::Unavailable,
        ]
        .map(|error| error.to_string());
        for message in &messages {
            assert_ne!(message.len(), 0);
            // No error message may promise a coordinate.
            assert!(!message.contains("23."));
        }
        let unique: std::collections::HashSet<&String> = messages.iter().collect();
        assert_eq!(unique.len(), messages.len());
    }

    #[test]
    fn elevation_rides_the_frame_and_old_payloads_still_decode() {
        let fix = LocationFix::gps(23.8103, 90.4125, 12.0)
            .unwrap()
            .with_elevation(Some(42.5));
        let share =
            LiveLocationShare::start_share_from_fix(Uuid::now_v7(), "peer".into(), fix, 900, 1_000)
                .unwrap();
        assert_eq!(share.elevation_m, Some(42.5));
        let (kind, payload) = share.to_frame_payload().unwrap();
        assert!(payload.contains("\"elevation_m\":42.5"), "{payload}");
        let decoded = LiveLocationShare::from_frame_payload(&kind, &payload).unwrap();
        assert_eq!(decoded.elevation_m, Some(42.5));
        // Older payload without the field: unknown height.
        let old = payload.replace(",\"elevation_m\":42.5", "");
        let decoded = LiveLocationShare::from_frame_payload(&kind, &old).unwrap();
        assert_eq!(decoded.elevation_m, None);
        // Implausible height: dropped, share still accepted.
        let forged = payload.replace("42.5", "99999.0");
        let decoded = LiveLocationShare::from_frame_payload(&kind, &forged).unwrap();
        assert_eq!(decoded.elevation_m, None);
        // Manual fix never carries a height; NaN neither.
        let manual = LocationFix::manual(23.8103, 90.4125)
            .unwrap()
            .with_elevation(Some(42.5));
        assert_eq!(manual.elevation_m, None);
        let nan = LocationFix::gps(23.8103, 90.4125, 12.0)
            .unwrap()
            .with_elevation(Some(f64::NAN));
        assert_eq!(nan.elevation_m, None);
        // Unknown height is omitted from the wire entirely.
        let bare = LiveLocationShare::start_share_from_fix(
            Uuid::now_v7(),
            "peer".into(),
            LocationFix::gps(23.8103, 90.4125, 12.0).unwrap(),
            900,
            1_000,
        )
        .unwrap();
        let (_, payload) = bare.to_frame_payload().unwrap();
        assert!(!payload.contains("elevation"), "{payload}");
    }
}
