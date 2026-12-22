//! Live-location trails + geofence arrival alerts (innovation).
//!
//! Privacy shape (see `aether_messaging::location_trail`): the
//! trail is built on this device from received updates only,
//! in memory, and dies with the share — unless the user
//! explicitly opts in to encrypted on-device trail
//! persistence (default off; turning it off deletes every
//! saved trail; the sharer is never told). The geofence exists
//! only on this device — persisted receiver-only in the
//! encrypted store so it survives restart and reattaches to
//! the peer's next share — and is never sent to the sharer,
//! so an arrival alert around your home does not disclose
//! your home.
//! Sender-side precision snapping happens in the share handler
//! before encryption. GPX export is the one explicit way a
//! trail becomes a plaintext file: private defaults (area
//! snap, no times, trimmed ends), a generic file name, and
//! no identifiers/geofences/accuracy in the file. GPX
//! import is the mirror: a picked file is parsed locally
//! (bounded, entity-refusing), saved encrypted into the
//! open chat's saved trails, and never uploaded.
//!
//! This module owns the EN/BN text, the arrival-alert panel
//! wiring, the alert notification, and the periodic GPS update
//! loop for our own shares (previously a share sent exactly
//! one point and then sat stale until expiry — there was no
//! trail to draw).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use aether_messaging::location::{LiveLocationShare, LocationSource};
use aether_messaging::location_trail::{
    Geofence, GeofenceAlert, GeofenceSide, GeofenceTrigger, GpxExportError, GpxExportOptions,
    GpxImport, GpxImportError, LocationTrail, SharePrecision, TrailMapProjection, TrailPoint,
    compass_label, elevation_profile, read_gpx, trail_map_projection, write_gpx,
};
use serde::{Deserialize, Serialize};
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
};
use tracing::warn;
use uuid::Uuid;

use crate::{
    AppState, AppWindow, GeofenceItem, SavedTrailItem, conversation_members, display_name_for,
    fan_out_envelope_with_own_devices, is_bn, now_millis, open_conversation_id,
};

/// How often our own GPS share re-fixes and sends an update.
/// Only while a share is live; stopping/expiring ends the loop.
const UPDATE_INTERVAL: Duration = Duration::from_secs(30);
/// Default arrival-alert radius from the panel, metres:
/// the preselected chip, and the fallback when the panel
/// reports no chip selected.
pub(crate) const ARRIVAL_RADIUS_M: f64 = 250.0;

/// Encrypted-store key for the receiver-only geofence book.
/// The book lives in `app_state` (AEAD-encrypted at rest like
/// every other book) — never a plaintext side file, never on
/// the wire. The sharer is not told a fence exists.
const APP_STATE_GEOFENCE_BOOK: &str = "geofence_book";

/// One saved receiver-local fence, keyed to the conversation
/// and peer it watches so it reattaches to that peer's next
/// live share after a restart or a new share. This DTO is
/// app-local on purpose: the core `Geofence` type still has
/// no `Serialize` impl, so a fence cannot ride a frame by
/// accident — only this module writes it, only to the
/// encrypted store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SavedGeofence {
    /// Stable local fence id (kept across reattachments so
    /// Remove always names the same fence).
    pub id: Uuid,
    /// Conversation the fence was set in.
    pub conversation_id: Uuid,
    /// Peer whose shares it watches (receiver-side only).
    pub peer_id: String,
    /// Place label, e.g. "Home". Local only.
    pub label: String,
    /// Centre latitude.
    pub lat: f64,
    /// Centre longitude.
    pub lon: f64,
    /// Radius in metres (no upper cap).
    pub radius_m: f64,
    /// Trigger code: 0 arrive, 1 leave, 2 both.
    pub trigger_code: u8,
    /// When the user saved it, unix millis.
    pub created_millis: u64,
}

impl SavedGeofence {
    fn trigger(&self) -> Option<GeofenceTrigger> {
        match self.trigger_code {
            0 => Some(GeofenceTrigger::Arrive),
            1 => Some(GeofenceTrigger::Leave),
            2 => Some(GeofenceTrigger::Both),
            _ => None,
        }
    }

    /// Rebuild the core fence, validating centre/radius/
    /// trigger again — a corrupted or hand-edited book entry
    /// is dropped, never armed.
    fn to_fence(&self) -> Option<Geofence> {
        let mut fence = Geofence::new(
            self.label.clone(),
            self.lat,
            self.lon,
            self.radius_m,
            self.trigger()?,
        )
        .ok()?;
        fence.id = self.id;
        Some(fence)
    }

    fn same_place(&self, other: &Self) -> bool {
        self.conversation_id == other.conversation_id
            && self.peer_id == other.peer_id
            && self.label == other.label
            // Exact duplicate detection, not approximate
            // equality: compare bit patterns.
            && self.lat.to_bits() == other.lat.to_bits()
            && self.lon.to_bits() == other.lon.to_bits()
            && self.radius_m.to_bits() == other.radius_m.to_bits()
            && self.trigger_code == other.trigger_code
    }
}

/// All saved receiver-local fences. Unlimited count (Jami-
/// style, no cap); each entry is validated on load.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct GeofenceBook {
    /// Saved fences, insertion order.
    pub fences: Vec<SavedGeofence>,
}

impl GeofenceBook {
    /// Add a fence; an exact duplicate for the same
    /// conversation+peer is not stacked. Returns whether it
    /// was added.
    pub(crate) fn add(&mut self, fence: SavedGeofence) -> bool {
        if fence.to_fence().is_none()
            || self
                .fences
                .iter()
                .any(|saved| saved.id == fence.id || saved.same_place(&fence))
        {
            return false;
        }
        self.fences.push(fence);
        true
    }

    /// Remove one fence by id. Returns whether one went.
    pub(crate) fn remove(&mut self, fence_id: Uuid) -> bool {
        let before = self.fences.len();
        self.fences.retain(|saved| saved.id != fence_id);
        self.fences.len() != before
    }

    /// Remove every fence saved for a conversation.
    pub(crate) fn clear_conversation(&mut self, conversation_id: Uuid) -> usize {
        let before = self.fences.len();
        self.fences
            .retain(|saved| saved.conversation_id != conversation_id);
        before - self.fences.len()
    }

    /// Fences watching `peer_id` in `conversation_id`.
    pub(crate) fn for_peer(&self, conversation_id: Uuid, peer_id: &str) -> Vec<SavedGeofence> {
        self.fences
            .iter()
            .filter(|saved| saved.conversation_id == conversation_id && saved.peer_id == peer_id)
            .cloned()
            .collect()
    }

    /// Drop entries that no longer validate or duplicate an
    /// earlier entry (corrupted/hand-edited book hygiene).
    fn sanitised(mut self) -> Self {
        let mut kept: Vec<SavedGeofence> = Vec::new();
        for fence in std::mem::take(&mut self.fences) {
            if fence.to_fence().is_some()
                && !kept
                    .iter()
                    .any(|saved| saved.id == fence.id || saved.same_place(&fence))
            {
                kept.push(fence);
            }
        }
        self.fences = kept;
        self
    }
}

fn load_book(state: &AppState) -> GeofenceBook {
    match state
        .store
        .get_app_state::<GeofenceBook>(APP_STATE_GEOFENCE_BOOK)
    {
        Ok(Some(book)) => book.sanitised(),
        Ok(None) => GeofenceBook::default(),
        Err(e) => {
            // Never log fence contents (place names/coords).
            warn!("could not load saved geofences: {e}");
            GeofenceBook::default()
        }
    }
}

fn save_book(state: &AppState, book: &GeofenceBook) -> bool {
    match state.store.put_app_state(APP_STATE_GEOFENCE_BOOK, book) {
        Ok(()) => true,
        Err(e) => {
            warn!("could not persist saved geofences: {e}");
            false
        }
    }
}

/// Attach every saved fence for this conversation+peer to a
/// share that just appeared (first point after restart or a
/// fresh share). Called before the point is observed, so the
/// first proven side still never alerts. Receiver-only:
/// nothing is sent to the sharer. Returns fences attached.
pub(crate) fn attach_saved_geofences(
    state: &AppState,
    share_id: Uuid,
    conversation_id: Uuid,
    peer_id: &str,
) -> usize {
    let saved = load_book(state).for_peer(conversation_id, peer_id);
    if saved.is_empty() {
        return 0;
    }
    let mut attached = 0;
    if let Ok(mut tracker) = state.location_tracker.lock() {
        for entry in saved {
            if let Some(fence) = entry.to_fence()
                && tracker.add_geofence(share_id, fence)
            {
                attached += 1;
            }
        }
    }
    attached
}

/// Encrypted-store key for the opt-in saved-trail book.
/// Same `app_state` AEAD encryption as every other book —
/// never a plaintext side file, never on the wire. The
/// sender is not told their trail was saved.
const APP_STATE_TRAIL_BOOK: &str = "location_trail_book";

/// One saved trail point. App-local DTO on purpose: core
/// `TrailPoint` has no `Serialize` impl, so a trail can
/// only be persisted through this module, only to the
/// encrypted store, only after explicit opt-in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SavedTrailPoint {
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Accuracy in metres as reported by the sharer.
    pub accuracy_meters: f64,
    /// Source code: 0 GPS, 1 network, 2 manual.
    pub source_code: u8,
    /// Elevation in metres when the point carried one.
    /// Defaults `None` for books written before elevation
    /// profiles existed.
    #[serde(default)]
    pub elevation_m: Option<f64>,
    /// When this device received the point, unix millis.
    pub at_millis: u64,
}

impl SavedTrailPoint {
    fn from_point(point: &TrailPoint) -> Self {
        Self {
            lat: point.lat,
            lon: point.lon,
            accuracy_meters: point.accuracy_meters,
            source_code: match point.source {
                LocationSource::Gps => 0,
                LocationSource::Network => 1,
                LocationSource::Manual => 2,
            },
            elevation_m: point.elevation_m,
            at_millis: point.at_millis,
        }
    }

    fn to_point(&self) -> Option<TrailPoint> {
        let source = match self.source_code {
            0 => LocationSource::Gps,
            1 => LocationSource::Network,
            2 => LocationSource::Manual,
            _ => return None,
        };
        Some(TrailPoint {
            lat: self.lat,
            lon: self.lon,
            accuracy_meters: self.accuracy_meters,
            source,
            elevation_m: self.elevation_m,
            at_millis: self.at_millis,
        })
    }
}

/// One saved trail: the kept points of one share, keyed by
/// share id so a still-live share reattaches after restart.
/// Unlimited trails and points (thinning already bounded
/// what was kept); kept until the user deletes it or turns
/// persistence off, which deletes every saved trail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SavedTrail {
    /// Share the trail belongs to.
    pub share_id: Uuid,
    /// Conversation the share was in.
    pub conversation_id: Uuid,
    /// Sharer (the local peer for our own share).
    pub peer_id: String,
    /// Whether this was our own share's trail.
    pub is_mine: bool,
    /// Kept points, oldest first.
    pub points: Vec<SavedTrailPoint>,
    /// Jitter-filtered travelled distance, metres.
    pub total_distance_m: f64,
    /// Points received, kept + thinned.
    pub received: u64,
    /// When the share expires/expired, unix millis.
    pub share_expires_millis: u64,
    /// Last snapshot time, unix millis.
    pub updated_millis: u64,
    /// Whether this trail came from a GPX file the user
    /// explicitly imported (not a live share). Defaults
    /// false for books written before import existed.
    #[serde(default)]
    pub imported: bool,
    /// Sanitised name from the GPX file, local display
    /// only. Never sent anywhere.
    #[serde(default)]
    pub imported_name: Option<String>,
}

impl SavedTrail {
    /// Rebuild the core trail, re-validating every point —
    /// a corrupted or hand-edited entry is dropped whole,
    /// never drawn.
    fn to_trail(&self) -> Option<LocationTrail> {
        let points = self
            .points
            .iter()
            .map(SavedTrailPoint::to_point)
            .collect::<Option<Vec<_>>>()?;
        LocationTrail::restore(points, self.total_distance_m, self.received)
    }
}

/// The opt-in saved-trail book. `enabled` defaults to
/// `false`: with no book stored, nothing is ever written.
/// Turning it off deletes every saved trail in the same
/// write, so "off" never leaves history behind.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct TrailBook {
    /// Explicit user opt-in. Default off.
    pub enabled: bool,
    /// Saved trails, oldest snapshot first.
    pub trails: Vec<SavedTrail>,
}

impl TrailBook {
    /// Insert or replace the snapshot for a share. Returns
    /// `false` (no write needed) when persistence is off or
    /// the kept points are unchanged since the last
    /// snapshot — thinned-only updates wait for the next
    /// kept point instead of rewriting the book every 30 s.
    pub(crate) fn upsert(&mut self, trail: SavedTrail) -> bool {
        if !self.enabled || trail.points.is_empty() || trail.to_trail().is_none() {
            return false;
        }
        if let Some(existing) = self
            .trails
            .iter_mut()
            .find(|saved| saved.share_id == trail.share_id)
        {
            if existing.points == trail.points {
                return false;
            }
            *existing = trail;
            return true;
        }
        self.trails.push(trail);
        true
    }

    /// Save a trail the user explicitly imported from a
    /// GPX file. Importing is itself the opt-in to keep
    /// it, so this turns trail saving on (the panel note
    /// and the import status both say so, and turning
    /// saving off afterwards deletes it like every saved
    /// trail). Returns `false` for an invalid/empty trail.
    pub(crate) fn add_imported(&mut self, trail: SavedTrail) -> bool {
        if trail.points.is_empty() || trail.to_trail().is_none() {
            return false;
        }
        self.enabled = true;
        self.trails.push(trail);
        true
    }

    /// Remove one saved trail by share id.
    pub(crate) fn remove(&mut self, share_id: Uuid) -> bool {
        let before = self.trails.len();
        self.trails.retain(|saved| saved.share_id != share_id);
        self.trails.len() != before
    }

    /// Turn persistence off and delete every saved trail.
    /// Returns how many trails were deleted.
    pub(crate) fn disable_and_clear(&mut self) -> usize {
        self.enabled = false;
        let count = self.trails.len();
        self.trails.clear();
        count
    }

    /// Drop entries that no longer validate, and duplicate
    /// share ids beyond the newest snapshot (corrupted or
    /// hand-edited book hygiene). A disabled book holds no
    /// trails at all — any found are purged on load.
    fn sanitised(mut self) -> Self {
        if !self.enabled {
            self.trails.clear();
            return self;
        }
        let mut kept: Vec<SavedTrail> = Vec::new();
        for trail in std::mem::take(&mut self.trails) {
            if trail.points.is_empty() || trail.to_trail().is_none() {
                continue;
            }
            if let Some(existing) = kept
                .iter_mut()
                .find(|saved| saved.share_id == trail.share_id)
            {
                if trail.updated_millis >= existing.updated_millis {
                    *existing = trail;
                }
            } else {
                kept.push(trail);
            }
        }
        self.trails = kept;
        self
    }
}

fn load_trail_book(state: &AppState) -> TrailBook {
    match state.store.get_app_state::<TrailBook>(APP_STATE_TRAIL_BOOK) {
        Ok(Some(book)) => book.sanitised(),
        Ok(None) => TrailBook::default(),
        Err(e) => {
            // Never log trail contents (coordinates).
            warn!("could not load saved location trails: {e}");
            TrailBook::default()
        }
    }
}

fn save_trail_book(state: &AppState, book: &TrailBook) -> bool {
    match state.store.put_app_state(APP_STATE_TRAIL_BOOK, book) {
        Ok(()) => true,
        Err(e) => {
            warn!("could not persist saved location trails: {e}");
            false
        }
    }
}

/// Snapshot a share's current trail into the encrypted
/// book — only when the user opted in. Called after each
/// observed point (incoming and our own); unchanged kept
/// points skip the write. The sharer is never told.
pub(crate) fn persist_trail(state: &AppState, share: &LiveLocationShare) {
    let mut book = load_trail_book(state);
    if !book.enabled {
        return;
    }
    let snapshot = {
        let Ok(tracker) = state.location_tracker.lock() else {
            return;
        };
        let Some(trail) = tracker.trail(share.share_id) else {
            return;
        };
        SavedTrail {
            share_id: share.share_id,
            conversation_id: share.conversation_id,
            peer_id: share.peer_id.clone(),
            is_mine: share.peer_id == state.local_peer_id,
            points: trail
                .points()
                .iter()
                .map(SavedTrailPoint::from_point)
                .collect(),
            total_distance_m: trail.distance_m(),
            received: trail.received(),
            share_expires_millis: share.expires_at_millis,
            updated_millis: now_millis(),
            imported: false,
            imported_name: None,
        }
    };
    if book.upsert(snapshot) {
        save_trail_book(state, &book);
    }
}

/// Reattach a saved trail to a still-live share that just
/// reappeared (first point after an app restart), before
/// that point is observed, so the trail continues instead
/// of restarting. Only when opted in, only for the same
/// share + conversation + peer, and never over a live
/// trail. Returns whether it seeded.
pub(crate) fn restore_saved_trail(state: &AppState, share: &LiveLocationShare) -> bool {
    let book = load_trail_book(state);
    if !book.enabled || share.is_expired(now_millis()) {
        return false;
    }
    let Some(saved) = book.trails.iter().find(|saved| {
        saved.share_id == share.share_id
            && saved.conversation_id == share.conversation_id
            && saved.peer_id == share.peer_id
    }) else {
        return false;
    };
    let Some(trail) = saved.to_trail() else {
        return false;
    };
    state
        .location_tracker
        .lock()
        .is_ok_and(|mut tracker| tracker.seed_trail(share.share_id, trail))
}

/// Refresh the panel's saved-trail section: the opt-in
/// toggle state plus one row per saved trail in the open
/// chat (newest first), each with its schematic map and
/// its own Remove. Receiver-local only; nothing is sent.
pub(crate) fn refresh_saved_trail_items(app: &AppWindow, state: &AppState) {
    let bn = is_bn(state);
    let book = load_trail_book(state);
    app.set_trail_persistence_enabled(book.enabled);
    let mut items = Vec::new();
    if let Some(conversation_id) = open_conversation_id(state) {
        let mut saved: Vec<&SavedTrail> = book
            .trails
            .iter()
            .filter(|trail| trail.conversation_id == conversation_id)
            .collect();
        saved.sort_by_key(|trail| std::cmp::Reverse(trail.updated_millis));
        for trail in saved {
            let Some(core) = trail.to_trail() else {
                continue;
            };
            let map = trail_map_render(Some(&core), &[], bn);
            let profile = elevation_profile_render(Some(&core), bn);
            let distance = if trail.total_distance_m < 1_000.0 {
                format!("{:.0} m", trail.total_distance_m)
            } else {
                format!("{:.1} km", trail.total_distance_m / 1_000.0)
            };
            // Share expiry state from the saved record, so
            // a kept trail never reads as a live share after
            // its share window ended (imported GPX has no
            // share expiry: 0).
            let expiry = if trail.share_expires_millis == 0 {
                ""
            } else if trail.share_expires_millis > now_millis() {
                if bn {
                    "শেয়ার এখনো চলছে · "
                } else {
                    "share still live · "
                }
            } else if bn {
                "শেয়ারের মেয়াদ শেষ · "
            } else {
                "share expired · "
            };
            let detail = if bn {
                format!(
                    "{}টি পয়েন্ট · {distance} · {expiry}{}{}",
                    trail.points.len(),
                    if trail.imported {
                        "GPX থেকে আনা · "
                    } else {
                        ""
                    },
                    "এনক্রিপ্ট করে সংরক্ষিত"
                )
            } else {
                format!(
                    "{} points · {distance} · {expiry}{}saved encrypted",
                    trail.points.len(),
                    if trail.imported {
                        "imported GPX · "
                    } else {
                        ""
                    }
                )
            };
            items.push(SavedTrailItem {
                id: SharedString::from(trail.share_id.to_string()),
                label: SharedString::from(if trail.imported {
                    trail.imported_name.clone().unwrap_or_else(|| {
                        if bn {
                            "আনা GPX ট্রেইল".to_string()
                        } else {
                            "Imported GPX trail".to_string()
                        }
                    })
                } else if trail.is_mine {
                    if bn {
                        "আমার শেয়ার".to_string()
                    } else {
                        "My share".to_string()
                    }
                } else {
                    display_name_for(state, &trail.peer_id)
                }),
                detail: SharedString::from(detail),
                has_map: map.is_some(),
                map_note: SharedString::from(
                    map.as_ref().map_or_default(|render| render.note.clone()),
                ),
                map: map.map_or_default(|render| render.image),
                has_profile: profile.is_some(),
                profile_note: SharedString::from(
                    profile
                        .as_ref()
                        .map_or_default(|render| render.note.clone()),
                ),
                profile: profile.map_or_default(|render| render.image),
            });
        }
    }
    app.set_saved_trail_items(ModelRc::new(VecModel::from(items)));
}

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
/// back to "here", no chip selected (non-positive) falls
/// back to [`ARRIVAL_RADIUS_M`], a non-empty custom radius
/// overrides the chip and must parse and meet the core
/// minimum (below 25 m GPS noise makes arrival a coin
/// flip), and an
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
        if radius_chip_m > 0 {
            f64::from(radius_chip_m)
        } else {
            ARRIVAL_RADIUS_M
        }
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
    if let Some(speed) = trail.current_speed_mps(now)
        && speed >= 0.5
    {
        parts.push(format!("{:.0} km/h", speed * 3.6));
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
const N_BITMAP: [&str; 7] = [
    "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#",
];

type Rgba = (u8, u8, u8, u8);
const GRID: Rgba = (128, 128, 128, 70);
const TRAIL: Rgba = (44, 107, 237, 255); // Signal cobalt
const TRAIL_SOFT: Rgba = (44, 107, 237, 90);
const START: Rgba = (110, 110, 110, 255);
const FENCE: Rgba = (217, 119, 6, 255);
const INK: Rgba = (128, 128, 128, 255);

fn blend(pixels: &mut [u8], x: i32, y: i32, colour: Rgba) {
    if x < 0 || y < 0 || x >= MAP_WIDTH.cast_signed() || y >= MAP_HEIGHT.cast_signed() {
        return;
    }
    #[expect(clippy::cast_sign_loss)] // clamped/bounded above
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
    // Pixel coordinates are bounded by the fixed map raster;
    // saturating conversion keeps out-of-range centres safe.
    #[expect(clippy::cast_possible_truncation)] // map-bounded pixel geometry
    let to_px = |v: f64| i32::try_from(v.round() as i64).unwrap_or(i32::MAX);
    let r = to_px(radius.ceil());
    for y in (to_px(cy) - r)..=(to_px(cy) + r) {
        for x in (to_px(cx) - r)..=(to_px(cx) + r) {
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
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped/bounded above
    let steps = ((radius * std::f64::consts::TAU) as usize).clamp(24, 4_096);
    for step in 0..steps {
        if dashed && (step * 12 / steps) % 2 == 1 {
            continue;
        }
        #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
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
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped/bounded above
    let steps = (distance.ceil() as usize).max(1);
    for step in 0..=steps {
        #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
    if let Some(current) = points.last()
        && current.accuracy_meters < aether_messaging::MAX_LOCATION_ACCURACY_METERS
    {
        // Accuracy disc, clipped by the canvas. A manual
        // point's unknown accuracy is not drawn as a fake
        // precise circle.

        let (cx, cy) = px(current.lat, current.lon);
        let radius_px = current.accuracy_meters / map.width_m * f64::from(MAP_WIDTH);
        if radius_px > 6.0 {
            disc(&mut pixels, cx, cy, radius_px.min(320.0), TRAIL_SOFT);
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
    for (row, line) in N_BITMAP.iter().enumerate() {
        for (col, cell) in line.chars().enumerate() {
            if cell == '#' {
                #[expect(clippy::cast_precision_loss)]
                // display geometry, precision loss immaterial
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

/// Rendered elevation profile plus its honest caption.
pub(crate) struct ElevationProfileRender {
    /// The profile image (transparent background).
    pub image: Image,
    /// Caption: gain/loss, range, current height, coverage.
    pub note: String,
}

/// Profile raster height; width matches the map raster so
/// the shared disc/line helpers (bound to the map width)
/// draw it correctly.
const PROFILE_HEIGHT: u32 = 160;

/// Build the elevation profile for a trail row, or `None`
/// when fewer than two points carry a height — no flat
/// sea-level line is ever invented. The caption states the
/// source honestly: GPS altitude / GPX elevation is
/// approximate, and the coverage count says how many of the
/// kept points the profile rests on.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
pub(crate) fn elevation_profile_render(
    trail: Option<&LocationTrail>,
    bn: bool,
) -> Option<ElevationProfileRender> {
    let profile = elevation_profile(trail?)?;
    let mut pixels = vec![0u8; (MAP_WIDTH * PROFILE_HEIGHT * 4) as usize];
    let (left, right) = (18.0, f64::from(MAP_WIDTH) - 18.0);
    let (top, bottom) = (16.0, f64::from(PROFILE_HEIGHT) - 20.0);
    // Frame the real range with breathing room; a nearly
    // flat trail still gets a 10 m span so jitter does not
    // draw as a mountain range.
    let span = (profile.max_m - profile.min_m).max(10.0);
    let mid = f64::midpoint(profile.max_m, profile.min_m);
    let (lo, hi) = (mid - span * 0.62, mid + span * 0.62);
    let total_distance = profile
        .samples
        .last()
        .map_or(0.0, |sample| sample.distance_m);
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let last_index = (profile.samples.len() - 1) as f64;
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let xy = |index: usize, distance_m: f64, elevation_m: f64| {
        // Distance is the honest x-axis; a stationary trail
        // (all samples at one spot) falls back to order.
        let fraction = if total_distance > 1.0 {
            distance_m / total_distance
        } else {
            index as f64 / last_index
        };
        (
            left + fraction.clamp(0.0, 1.0) * (right - left),
            bottom - (elevation_m - lo) / (hi - lo) * (bottom - top),
        )
    };
    // Horizontal gridlines at min / mid / max.
    for elevation in [profile.min_m, mid, profile.max_m] {
        let (_, y) = xy(0, 0.0, elevation);
        thick_line(&mut pixels, (left, y), (right, y), 0.6, GRID);
    }
    // Soft fill under the line, then the line itself.
    let points: Vec<(f64, f64)> = profile
        .samples
        .iter()
        .enumerate()
        .map(|(index, sample)| xy(index, sample.distance_m, sample.elevation_m))
        .collect();
    for &(x, y) in &points {
        thick_line(&mut pixels, (x, y), (x, bottom), 1.4, TRAIL_SOFT);
    }
    for pair in points.windows(2) {
        thick_line(&mut pixels, pair[0], pair[1], 2.6, TRAIL);
    }
    // Highest point amber, lowest grey, current cobalt —
    // the caption carries the numbers.
    if let Some((index, _)) = profile
        .samples
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.elevation_m.total_cmp(&b.1.elevation_m))
    {
        disc(&mut pixels, points[index].0, points[index].1, 5.0, FENCE);
    }
    if let Some((index, _)) = profile
        .samples
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.elevation_m.total_cmp(&b.1.elevation_m))
    {
        disc(&mut pixels, points[index].0, points[index].1, 5.0, START);
    }
    if let Some(&(x, y)) = points.last() {
        disc(&mut pixels, x, y, 7.5, (255, 255, 255, 255));
        disc(&mut pixels, x, y, 5.0, TRAIL);
    }
    let buffer =
        SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&pixels, MAP_WIDTH, PROFILE_HEIGHT);
    let grade = match (
        profile.steepest_ascent_percent,
        profile.steepest_descent_percent,
        bn,
    ) {
        (Some(up), Some(down), false) => format!(" · steepest +{up:.0}% / {down:.0}%"),
        (Some(up), Some(down), true) => format!(" · সবচেয়ে খাড়া +{up:.0}% / {down:.0}%"),
        (Some(up), None, false) => format!(" · steepest +{up:.0}%"),
        (Some(up), None, true) => format!(" · সবচেয়ে খাড়া +{up:.0}%"),
        (None, Some(down), false) => format!(" · steepest {down:.0}%"),
        (None, Some(down), true) => format!(" · সবচেয়ে খাড়া {down:.0}%"),
        (None, None, _) => String::new(),
    };
    let note = if bn {
        format!(
            "উচ্চতা ↑{:.0} মি ↓{:.0} মি · {:.0}–{:.0} মি · এখন {:.0} মি{grade} · {}টির মধ্যে {} পয়েন্টের উচ্চতা থেকে (GPS/GPX, আনুমানিক)",
            profile.gain_m,
            profile.loss_m,
            profile.min_m,
            profile.max_m,
            profile.current_m,
            profile.points_total,
            profile.points_with_elevation,
        )
    } else {
        format!(
            "Elevation ↑{:.0} m ↓{:.0} m · {:.0}–{:.0} m · now {:.0} m{grade} · from {} of {} points (GPS/GPX height, approximate)",
            profile.gain_m,
            profile.loss_m,
            profile.min_m,
            profile.max_m,
            profile.current_m,
            profile.points_with_elevation,
            profile.points_total,
        )
    };
    Some(ElevationProfileRender {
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

/// Refresh the panel's list of armed fences for the open
/// chat: one row per fence per incoming share (a share may
/// carry any number — Home, Office, …), each removable on
/// its own. Receiver-local only; nothing here is sent.
pub(crate) fn refresh_geofence_items(app: &AppWindow, state: &AppState) {
    // Saved-trail section follows the same cadence.
    refresh_saved_trail_items(app, state);
    let bn = is_bn(state);
    let mut items = Vec::new();
    if let Some(conversation_id) = open_conversation_id(state) {
        if let Ok(tracker) = state.location_tracker.lock() {
            for share in tracker.active_for(conversation_id, now_millis()) {
                if share.peer_id == state.local_peer_id {
                    continue;
                }
                for watch in tracker.geofences(share.share_id) {
                    let side = match (watch.side(), bn) {
                        (GeofenceSide::Inside, false) => "inside",
                        (GeofenceSide::Inside, true) => "ভেতরে",
                        (GeofenceSide::Outside, false) => "outside",
                        (GeofenceSide::Outside, true) => "বাইরে",
                        (GeofenceSide::Unknown, false) => "watching",
                        (GeofenceSide::Unknown, true) => "নজরে আছে",
                    };
                    items.push(GeofenceItem {
                        id: SharedString::from(watch.fence.id.to_string()),
                        label: SharedString::from(watch.fence.label.clone()),
                        detail: SharedString::from(format!(
                            "{} · {side} · {} · {}",
                            display_name_for(state, &share.peer_id),
                            radius_text(watch.fence.radius_m, bn),
                            trigger_text(watch.fence.trigger, bn)
                        )),
                    });
                }
            }
        }
        // Saved fences with no live share right now still
        // list (and stay removable): they reattach to the
        // peer's next share. Honest "waiting" detail, EN/BN.
        let active_ids: Vec<String> = items.iter().map(|item| item.id.to_string()).collect();
        for saved in load_book(state).fences {
            if saved.conversation_id != conversation_id
                || active_ids.contains(&saved.id.to_string())
            {
                continue;
            }
            let Some(trigger) = saved.trigger() else {
                continue;
            };
            items.push(GeofenceItem {
                id: SharedString::from(saved.id.to_string()),
                label: SharedString::from(saved.label.clone()),
                detail: SharedString::from(format!(
                    "{} · {} · {} · {}",
                    display_name_for(state, &saved.peer_id),
                    if bn {
                        "সংরক্ষিত — পরের শেয়ারের অপেক্ষা"
                    } else {
                        "saved — waiting for their next share"
                    },
                    radius_text(saved.radius_m, bn),
                    trigger_text(trigger, bn)
                )),
            });
        }
    }
    app.set_geofence_items(ModelRc::new(VecModel::from(items)));
}

/// Build the saved-trail row for an imported GPX trail in
/// the open chat. The share id is a fresh local id (the
/// file's identifiers, if any, are never adopted), the
/// peer is ourselves, and it never expires or reattaches
/// to a live share.
pub(crate) fn saved_imported_trail(
    conversation_id: Uuid,
    local_peer_id: &str,
    import: &GpxImport,
    now: u64,
) -> SavedTrail {
    SavedTrail {
        share_id: Uuid::now_v7(),
        conversation_id,
        peer_id: local_peer_id.to_string(),
        is_mine: true,
        points: import
            .trail
            .points()
            .iter()
            .map(SavedTrailPoint::from_point)
            .collect(),
        total_distance_m: import.trail.distance_m(),
        received: import.trail.received(),
        share_expires_millis: 0,
        updated_millis: now,
        imported: true,
        imported_name: import.name.clone(),
    }
}

/// Honest EN/BN status for a finished GPX import: counts,
/// distance, segments, skipped points, whether times came
/// from the file, and that it is saved encrypted with
/// trail saving now on. Never coordinates.
pub(crate) fn gpx_import_status(import: &GpxImport, bn: bool) -> String {
    let stats = &import.stats;
    let distance = import.trail.distance_m();
    let distance_text = if distance < 1_000.0 {
        format!("{distance:.0} m")
    } else {
        format!("{:.1} km", distance / 1_000.0)
    };
    let name = import.name.as_deref().unwrap_or("");
    if bn {
        let mut text = format!(
            "GPX আনা হয়েছে{}: {}টি পয়েন্ট · {distance_text} · {}টি অংশ",
            if name.is_empty() {
                String::new()
            } else {
                format!(" “{name}”")
            },
            stats.points_read,
            stats.segments
        );
        if stats.points_skipped > 0 {
            let _ = write!(text, " · {}টি অবৈধ পয়েন্ট বাদ", stats.points_skipped);
        }
        text.push_str(if stats.has_timestamps {
            " · ফাইলের সময়সহ"
        } else {
            " · ফাইলে সময় ছিল না"
        });
        text.push_str(
            "। এই চ্যাটে এনক্রিপ্ট করে সংরক্ষিত; ট্রেইল সংরক্ষণ এখন চালু (বন্ধ করলে সব সংরক্ষিত ট্রেইল মুছে যাবে)। কিছুই আপলোড হয়নি।",
        );
        text
    } else {
        let mut text = format!(
            "GPX imported{}: {} points · {distance_text} · {} segment(s)",
            if name.is_empty() {
                String::new()
            } else {
                format!(" “{name}”")
            },
            stats.points_read,
            stats.segments
        );
        if stats.points_skipped > 0 {
            let _ = write!(text, " · {} invalid point(s) skipped", stats.points_skipped);
        }
        text.push_str(if stats.has_timestamps {
            " · with the file's times"
        } else {
            " · the file had no times"
        });
        text.push_str(
            ". Saved encrypted in this chat; trail saving is now on (turning it off deletes every saved trail). Nothing was uploaded.",
        );
        text
    }
}

/// Honest EN/BN status for a refused GPX import.
pub(crate) fn gpx_import_error_text(error: &GpxImportError, bn: bool) -> String {
    match (error, bn) {
        (GpxImportError::NotGpx, false) => {
            "That file is not a GPX document — nothing was imported.".to_string()
        }
        (GpxImportError::NotGpx, true) => "এই ফাইলটি GPX নয় — কিছু আনা হয়নি।".to_string(),
        (GpxImportError::UnsafeXml, false) => {
            "That GPX file declares XML entities and was refused for safety — nothing was imported."
                .to_string()
        }
        (GpxImportError::UnsafeXml, true) => {
            "এই GPX ফাইলে XML entity আছে, নিরাপত্তার জন্য বাতিল — কিছু আনা হয়নি।".to_string()
        }
        (GpxImportError::Empty, false) => {
            "That GPX file has no usable track, route, or waypoint points — nothing was imported."
                .to_string()
        }
        (GpxImportError::Empty, true) => {
            "এই GPX ফাইলে ব্যবহারযোগ্য ট্র্যাক/রুট/ওয়েপয়েন্ট নেই — কিছু আনা হয়নি।".to_string()
        }
        (GpxImportError::Io(_), false) => {
            "The GPX file could not be read — nothing was imported.".to_string()
        }
        (GpxImportError::Io(_), true) => "GPX ফাইলটি পড়া যায়নি — কিছু আনা হয়নি।".to_string(),
    }
}

/// Parse the GPX panel choices honestly: unknown precision
/// or trim codes are refused, never silently exact/untrimmed.
/// Defaults in the panel are the private ones (area, no
/// times, 250 m trim — see `GpxExportOptions::default`).
pub(crate) fn parse_gpx_options(
    precision_code: i32,
    include_timestamps: bool,
    trim_m: i32,
    bn: bool,
) -> Result<GpxExportOptions, String> {
    let precision = SharePrecision::from_code(precision_code).ok_or_else(|| {
        if bn {
            "GPX নির্ভুলতা বেছে নিন: সঠিক, এলাকা, বা শহর".to_string()
        } else {
            "choose GPX precision: exact, area, or city".to_string()
        }
    })?;
    let trim_ends_m = match trim_m {
        0 => 0.0,
        250 => 250.0,
        1_000 => 1_000.0,
        _ => {
            return Err(if bn {
                "GPX প্রান্ত ছাঁটাই বেছে নিন: নেই, ২৫০মি, বা ১কিমি".to_string()
            } else {
                "choose GPX end trim: none, 250 m, or 1 km".to_string()
            });
        }
    };
    Ok(GpxExportOptions {
        precision,
        include_timestamps,
        trim_ends_m,
    })
}

/// One-line privacy summary of an export, for the status
/// line — the user sees exactly what left the encrypted
/// store, in their language.
pub(crate) fn gpx_privacy_summary(options: GpxExportOptions, bn: bool) -> String {
    let precision = match (options.precision, bn) {
        (SharePrecision::Exact, false) => "exact coordinates",
        (SharePrecision::Exact, true) => "সঠিক স্থানাঙ্ক",
        (SharePrecision::Neighbourhood, false) => "area ~500 m",
        (SharePrecision::Neighbourhood, true) => "এলাকা ~৫০০মি",
        (SharePrecision::City, false) => "city ~5 km",
        (SharePrecision::City, true) => "শহর ~৫কিমি",
    };
    let times = match (options.include_timestamps, bn) {
        (true, false) => "with times",
        (true, true) => "সময়সহ",
        (false, false) => "no times",
        (false, true) => "সময় ছাড়া",
    };
    let trim = if options.trim_ends_m <= 0.0 {
        if bn {
            "প্রান্ত ছাঁটা নেই"
        } else {
            "ends kept"
        }
        .to_string()
    } else if bn {
        format!("প্রান্ত {} ছাঁটা", radius_text(options.trim_ends_m, true))
    } else {
        format!("ends trimmed {}", radius_text(options.trim_ends_m, false))
    };
    format!("{precision} · {times} · {trim}")
}

/// Generic GPX file name: no peer, place, conversation, or
/// date — a shared file must not name whose trail it is.
const GPX_FILE_NAME: &str = "aether-location-trail.gpx";
const GPX_MIME: &str = "application/gpx+xml";

/// Delete previous plaintext GPX scratch exports (each in
/// its own subdir of `trail-exports/`), keeping `keep`.
/// A shared file must survive until the receiving app reads
/// it, so the newest scratch is pruned at the *next*
/// export instead of accumulating plaintext trails forever.
fn prune_trail_exports(state: &AppState, keep: &std::path::Path) {
    let dir = state.data_dir.join("trail-exports");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if entry.path() != keep {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Write one trail to a GPX scratch file on a background
/// thread, then Save (shared storage) or Share (system
/// sheet) it. The trail clone and options are captured at
/// tap time. Refusals (empty/trimmed-away) write no file
/// and say so; success reports points written/omitted and
/// the privacy summary. Nothing is sent to the sharer.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn export_trail_gpx(
    state: &Arc<AppState>,
    weak: &slint::Weak<AppWindow>,
    trail: LocationTrail,
    options: GpxExportOptions,
    share: bool,
) {
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let scratch_dir = state
            .data_dir
            .join("trail-exports")
            .join(Uuid::now_v7().to_string());
        prune_trail_exports(&state, &scratch_dir);
        let path = scratch_dir.join(GPX_FILE_NAME);
        let written =
            (|| -> Result<aether_messaging::location_trail::GpxExportStats, GpxExportError> {
                std::fs::create_dir_all(&scratch_dir)?;
                let file = std::fs::File::create(&path)?;
                let mut writer = std::io::BufWriter::new(file);
                let gpx_stats = write_gpx(&trail, options, &mut writer)?;
                std::io::Write::flush(&mut writer)?;
                Ok(gpx_stats)
            })();
        if written.is_err() {
            // A refused/failed export leaves no plaintext
            // scratch behind.
            let _ = std::fs::remove_dir_all(&scratch_dir);
        }
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let bn = is_bn(&state);
            let status = match written {
                Err(GpxExportError::Empty) => {
                    if bn {
                        "এখনো কোনো ট্রেইল পয়েন্ট নেই — GPX তৈরি হয়নি।".to_string()
                    } else {
                        "No trail points yet — no GPX was created.".to_string()
                    }
                }
                Err(GpxExportError::TrimmedAway) => {
                    if bn {
                        "প্রান্ত ছাঁটাইয়ে পুরো ট্রেইল বাদ গেছে — কম ছাঁটাই বেছে নিন। GPX তৈরি হয়নি।".to_string()
                    } else {
                        "End trimming removed the whole trail — choose a smaller trim. No GPX was created."
                            .to_string()
                    }
                }
                Err(error) => {
                    warn!("GPX export failed: {error}");
                    if bn {
                        "GPX তৈরি করা যায়নি।".to_string()
                    } else {
                        "The GPX file could not be created.".to_string()
                    }
                }
                Ok(gpx_stats) => {
                    let summary = gpx_privacy_summary(options, bn);
                    let counts = if bn {
                        format!(
                            "{}টি পয়েন্ট, {}টি বাদ",
                            gpx_stats.points_written, gpx_stats.points_omitted
                        )
                    } else {
                        format!(
                            "{} points, {} omitted",
                            gpx_stats.points_written, gpx_stats.points_omitted
                        )
                    };
                    if share {
                        #[cfg(target_os = "android")]
                        {
                            match crate::android::share_received_file(
                                &state.data_dir,
                                &path,
                                GPX_MIME,
                            ) {
                                Ok(()) => {
                                    if bn {
                                        format!(
                                            "GPX শেয়ারের জন্য তৈরি ({counts} · {summary})। ফাইলটি এনক্রিপ্ট করা নয়।"
                                        )
                                    } else {
                                        format!(
                                            "GPX ready to share ({counts} · {summary}). The file is not encrypted."
                                        )
                                    }
                                }
                                Err(e) => {
                                    warn!("GPX share failed: {e}");
                                    let _ = std::fs::remove_dir_all(&scratch_dir);
                                    if bn {
                                        "GPX শেয়ার করা যায়নি।".to_string()
                                    } else {
                                        "Sharing the GPX failed.".to_string()
                                    }
                                }
                            }
                        }
                        #[cfg(not(target_os = "android"))]
                        {
                            let _ = GPX_MIME;
                            if bn {
                                format!(
                                    "GPX সেভ হয়েছে: {} ({counts} · {summary})। ফাইলটি এনক্রিপ্ট করা নয়।",
                                    path.display()
                                )
                            } else {
                                format!(
                                    "GPX saved: {} ({counts} · {summary}). The file is not encrypted.",
                                    path.display()
                                )
                            }
                        }
                    } else {
                        #[cfg(target_os = "android")]
                        {
                            match crate::android::export_received_file(&path, GPX_MIME) {
                                Ok(location) => {
                                    // Shared-storage copy made;
                                    // the plaintext scratch goes.
                                    let _ = std::fs::remove_dir_all(&scratch_dir);
                                    if bn {
                                        format!(
                                            "GPX সেভ হয়েছে: {location} ({counts} · {summary})। ফাইলটি এনক্রিপ্ট করা নয়।"
                                        )
                                    } else {
                                        format!(
                                            "GPX saved: {location} ({counts} · {summary}). The file is not encrypted."
                                        )
                                    }
                                }
                                Err(e) => {
                                    warn!("GPX save failed: {e}");
                                    let _ = std::fs::remove_dir_all(&scratch_dir);
                                    if bn {
                                        "GPX সেভ করা যায়নি।".to_string()
                                    } else {
                                        "The GPX file could not be saved.".to_string()
                                    }
                                }
                            }
                        }
                        #[cfg(not(target_os = "android"))]
                        {
                            let _ = GPX_MIME;
                            if bn {
                                format!(
                                    "GPX সেভ হয়েছে: {} ({counts} · {summary})। ফাইলটি এনক্রিপ্ট করা নয়।",
                                    path.display()
                                )
                            } else {
                                format!(
                                    "GPX saved: {} ({counts} · {summary}). The file is not encrypted.",
                                    path.display()
                                )
                            }
                        }
                    }
                }
            };
            app.set_location_status(SharedString::from(status.clone()));
            app.set_status_text(SharedString::from(status));
        });
    });
}

/// Wire the arrival-alert panel callbacks: add a fence centred
/// on the coordinates in the location fields (the user's own
/// place, typed or GPS-filled) to every incoming share in the
/// open chat — adding never replaces the share's other
/// fences — remove one fence by id, or clear them all. Fences
/// persist receiver-only in the encrypted store (keyed to
/// conversation+peer, so they reattach to the next share and
/// survive restart) and arm on live shares in the tracker —
/// nothing is ever sent to the sharer. Adding works before a
/// share starts too: the saved fence waits for it.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
        // Who it watches: peers with a live incoming share
        // now, else every other member of the chat — the
        // saved fence waits and reattaches to their next
        // share. Saved receiver-only in the encrypted store.
        let mut peers: Vec<String> = Vec::new();
        let mut incoming: Vec<(Uuid, String)> = Vec::new();
        if let Ok(tracker) = state_clone.location_tracker.lock() {
            for share in tracker.active_for(conversation_id, now) {
                if share.peer_id != state_clone.local_peer_id {
                    incoming.push((share.share_id, share.peer_id.clone()));
                    if !peers.contains(&share.peer_id) {
                        peers.push(share.peer_id.clone());
                    }
                }
            }
        }
        if peers.is_empty() {
            for member in conversation_members(&state_clone, conversation_id) {
                if member != state_clone.local_peer_id && !peers.contains(&member) {
                    peers.push(member);
                }
            }
        }
        let trigger_code = match editor.trigger {
            GeofenceTrigger::Arrive => 0,
            GeofenceTrigger::Leave => 1,
            GeofenceTrigger::Both => 2,
        };
        let mut book = load_book(&state_clone);
        let mut added = 0usize;
        for peer_id in &peers {
            if book.add(SavedGeofence {
                id: Uuid::now_v7(),
                conversation_id,
                peer_id: peer_id.clone(),
                label: editor.label.clone(),
                lat,
                lon,
                radius_m: editor.radius_m,
                trigger_code,
                created_millis: now,
            }) {
                added += 1;
            }
        }
        let persisted = added == 0 || save_book(&state_clone, &book);
        // Arm on live shares now (saved id, so Remove names
        // the same fence after restart too).
        for (share_id, peer_id) in &incoming {
            attach_saved_geofences(&state_clone, *share_id, conversation_id, peer_id);
        }
        let total = book
            .fences
            .iter()
            .filter(|saved| saved.conversation_id == conversation_id)
            .count();
        app.set_location_status(SharedString::from(if peers.is_empty() {
            if bn {
                "এই চ্যাটে অ্যালার্ট দেওয়ার মতো কেউ নেই।".to_string()
            } else {
                "Nobody in this chat to set an alert for.".to_string()
            }
        } else if !persisted {
            if bn {
                "অ্যালার্ট সংরক্ষণ করা যায়নি — আবার চেষ্টা করুন।".to_string()
            } else {
                "Could not save the alert — please try again.".to_string()
            }
        } else if added == 0 {
            if bn {
                format!(
                    "এই অ্যালার্টটি আগেই সংরক্ষিত আছে ({}) — মোট {total}টি অ্যালার্ট।",
                    editor.label
                )
            } else {
                format!(
                    "That exact alert is already saved ({}) — {total} alert(s) in this chat.",
                    editor.label
                )
            }
        } else if bn {
            format!(
                "অ্যালার্ট সংরক্ষিত: {} · {} · {} — মোট {total}টি, এই ডিভাইসে এনক্রিপ্ট করে রাখা, পরের শেয়ারেও কাজ করবে, শেয়ারকারী জানবেন না।",
                editor.label,
                radius_text(editor.radius_m, true),
                trigger_text(editor.trigger, true)
            )
        } else {
            format!(
                "Alert saved: {} · {} · {} — {total} in this chat, encrypted on this device only, works on their next share too, the sharer is not told.",
                editor.label,
                radius_text(editor.radius_m, false),
                trigger_text(editor.trigger, false)
            )
        }));
        crate::refresh_messages(&app, &state_clone);
    });

    // Remove one fence (by its local id) from whichever
    // incoming share carries it; the share's other fences
    // keep watching.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_remove_arrival_alert(move |fence_id| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(fence_id) = fence_id.trim().parse::<Uuid>() else {
            return;
        };
        // Saved book first (so it cannot reattach), then any
        // live watch carrying the same id.
        let mut book = load_book(&state_clone);
        if book.remove(fence_id) {
            save_book(&state_clone, &book);
        }
        if let Some(conversation_id) = open_conversation_id(&state_clone)
            && let Ok(mut tracker) = state_clone.location_tracker.lock()
        {
            let ids: Vec<Uuid> = tracker
                .active_for(conversation_id, now_millis())
                .iter()
                .map(|share| share.share_id)
                .collect();
            for share_id in ids {
                tracker.remove_geofence(share_id, fence_id);
            }
        }
        crate::refresh_messages(&app, &state_clone);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_arrival_alerts(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        if let Some(conversation_id) = open_conversation_id(&state_clone) {
            let mut book = load_book(&state_clone);
            if book.clear_conversation(conversation_id) > 0 {
                save_book(&state_clone, &book);
            }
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

    // Opt-in encrypted trail persistence toggle. Default
    // off: nothing is written until the user turns this on.
    // Turning it off deletes every saved trail in the same
    // write. The sharer is never told either way.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_trail_persistence(move |enabled| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let bn = is_bn(&state_clone);
        let mut book = load_trail_book(&state_clone);
        let deleted = if enabled {
            book.enabled = true;
            0
        } else {
            book.disable_and_clear()
        };
        let persisted = save_trail_book(&state_clone, &book);
        app.set_location_status(SharedString::from(if !persisted {
            if bn {
                "ট্রেইল সেটিং সংরক্ষণ করা যায়নি — আবার চেষ্টা করুন।".to_string()
            } else {
                "Could not save the trail setting — please try again.".to_string()
            }
        } else if enabled {
            if bn {
                "ট্রেইল সংরক্ষণ চালু: এই ডিভাইসে এনক্রিপ্ট করে রাখা হবে, শেয়ারকারী জানবেন না। বন্ধ করলেই সব সংরক্ষিত ট্রেইল মুছে যাবে।".to_string()
            } else {
                "Trail saving on: trails are kept encrypted on this device only, the sharer is not told. Turning it off deletes every saved trail.".to_string()
            }
        } else if bn {
            format!("ট্রেইল সংরক্ষণ বন্ধ — {deleted}টি সংরক্ষিত ট্রেইল মুছে গেছে।")
        } else {
            format!("Trail saving off — {deleted} saved trail(s) deleted.")
        }));
        crate::refresh_messages(&app, &state_clone);
    });

    // Remove one saved trail; the rest keep theirs.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_remove_saved_trail(move |share_id| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let Ok(share_id) = share_id.trim().parse::<Uuid>() else {
            return;
        };
        let mut book = load_trail_book(&state_clone);
        if book.remove(share_id) {
            save_trail_book(&state_clone, &book);
        }
        crate::refresh_messages(&app, &state_clone);
    });

    // Delete every saved trail, keeping the opt-in state.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_saved_trails(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let mut book = load_trail_book(&state_clone);
        if !book.trails.is_empty() {
            book.trails.clear();
            save_trail_book(&state_clone, &book);
        }
        crate::refresh_messages(&app, &state_clone);
    });

    // Import a GPX trail from a picked file into this
    // chat's saved trails. The picker blocks while the
    // user chooses and parsing streams the file, so both
    // run on a worker thread; cancelling changes nothing.
    // The file is only read on this device — never
    // uploaded, never sent to the chat — and the imported
    // trail is saved encrypted (importing turns trail
    // saving on; the panel note and status say so).
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_import_trail_gpx(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let bn = is_bn(&state_clone);
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            app.set_location_status(SharedString::from(if bn {
                "আগে একটি চ্যাট খুলুন — আনা GPX ট্রেইল সেই চ্যাটে সংরক্ষিত হবে।"
            } else {
                "Open a chat first — the imported GPX trail is saved in that chat."
            }));
            return;
        };
        let weak_for_done = weak.clone();
        let state_for_done = state_clone.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<Option<GpxImport>, String> {
                let local = crate::pick_gpx_file().map_err(|e| {
                    warn!("GPX picker failed: {e}");
                    if bn {
                        "ফাইল বাছাই করা যায়নি — কিছু আনা হয়নি।".to_string()
                    } else {
                        "Could not open the file picker — nothing was imported.".to_string()
                    }
                })?;
                let Some(local) = local else {
                    return Ok(None); // cancelled: silent
                };
                // `local` stays alive until the read is
                // done; on Android that is when the staged
                // temp copy is deleted. Streaming parse:
                // the file never becomes one giant string,
                // however many points it holds.
                let file = std::fs::File::open(local.path())
                    .map_err(|e| gpx_import_error_text(&GpxImportError::Io(e), bn))?;
                let mut reader = std::io::BufReader::new(file);
                read_gpx(&mut reader, now_millis())
                    .map(Some)
                    .map_err(|e| gpx_import_error_text(&e, bn))
            })();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(app) = weak_for_done.upgrade() else {
                    return;
                };
                match result {
                    Ok(None) => {}
                    Ok(Some(import)) => {
                        let saved = saved_imported_trail(
                            conversation_id,
                            &state_for_done.local_peer_id,
                            &import,
                            now_millis(),
                        );
                        let mut book = load_trail_book(&state_for_done);
                        let persisted =
                            book.add_imported(saved) && save_trail_book(&state_for_done, &book);
                        app.set_location_status(SharedString::from(if persisted {
                            gpx_import_status(&import, bn)
                        } else if bn {
                            "GPX পড়া হয়েছে কিন্তু এনক্রিপ্ট করে সংরক্ষণ করা যায়নি — আবার চেষ্টা করুন।"
                                .to_string()
                        } else {
                            "The GPX was read but could not be saved encrypted — please try again."
                                .to_string()
                        }));
                        crate::refresh_messages(&app, &state_for_done);
                    }
                    Err(message) => {
                        app.set_location_status(SharedString::from(message));
                    }
                }
            });
        });
    });

    // Explicit GPX export of a live or saved trail, under
    // the panel's privacy choices. The trail must belong
    // to the open chat; identifiers/geofences never enter
    // the file (core `write_gpx`), and nothing is sent to
    // the sharer.
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_trail_gpx(move |share_id, saved, share| {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let bn = is_bn(&state_clone);
        let options = match parse_gpx_options(
            app.get_gpx_precision(),
            app.get_gpx_include_timestamps(),
            app.get_gpx_trim_m(),
            bn,
        ) {
            Ok(options) => options,
            Err(message) => {
                app.set_location_status(SharedString::from(message));
                return;
            }
        };
        let Ok(share_id) = share_id.trim().parse::<Uuid>() else {
            return;
        };
        let Some(conversation_id) = open_conversation_id(&state_clone) else {
            return;
        };
        let trail = if saved {
            load_trail_book(&state_clone)
                .trails
                .iter()
                .find(|trail| {
                    trail.share_id == share_id && trail.conversation_id == conversation_id
                })
                .and_then(SavedTrail::to_trail)
        } else {
            state_clone
                .location_tracker
                .lock()
                .ok()
                .and_then(|tracker| {
                    let belongs = tracker
                        .get(share_id)
                        .is_some_and(|share| share.conversation_id == conversation_id);
                    if belongs {
                        tracker.trail(share_id).cloned()
                    } else {
                        None
                    }
                })
        };
        match trail {
            Some(trail) => export_trail_gpx(&state_clone, &weak, trail, options, share),
            None => {
                app.set_location_status(SharedString::from(if bn {
                    "এই ট্রেইলটি আর নেই — GPX তৈরি হয়নি।"
                } else {
                    "That trail is no longer here — no GPX was created."
                }));
            }
        }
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
                .map_or_default(|tracker| tracker.precision(share_id));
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
            fan_out_envelope_with_own_devices(&state, conversation_id, &envelope);
            if let Ok(mut tracker) = state.location_tracker.lock() {
                tracker.observe(updated.clone(), now_millis());
            }
            // Opt-in encrypted snapshot of our own trail too
            // (no-op unless the user turned saving on).
            persist_trail(&state, &updated);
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
        use aether_messaging::location_trail::{Geofence, GeofenceTrigger, GeofenceWatch};

        assert_eq!(trail_text(None, false, 0), "");
        let mut trail = LocationTrail::new();
        let point = |lat: f64, at: u64| TrailPoint {
            lat,
            lon: 90.4125,
            accuracy_meters: 10.0,
            source: LocationSource::Gps,
            elevation_m: None,
            at_millis: at,
        };
        trail.record(point(23.8103, 0));
        assert!(trail_text(Some(&trail), false, 0).contains("waiting"));
        trail.record(point(23.8203, 120_000));
        let en = trail_text(Some(&trail), false, 130_000);
        assert!(en.contains("2 points"), "{en}");
        assert!(en.contains("km"), "{en}");
        assert!(en.contains('N'), "{en}");
        let bn = trail_text(Some(&trail), true, 130_000);
        assert!(bn.contains("ট্রেইল"), "{bn}");
        assert_eq!(
            alert_text(GeofenceAlert::Arrived, "Rahim", "Home", false),
            "Rahim arrived near Home"
        );
        assert!(alert_text(GeofenceAlert::Left, "Rahim", "বাসা", true).contains("ছেড়েছেন"));
        assert_eq!(fence_text(&[], false), "");
        // Multiple fences on one share list side by side,
        // each with its own radius/trigger, EN and BN.
        let watches = vec![
            GeofenceWatch::new(
                Geofence::new(
                    "Home".into(),
                    23.8103,
                    90.4125,
                    250.0,
                    GeofenceTrigger::Arrive,
                )
                .unwrap(),
            ),
            GeofenceWatch::new(
                Geofence::new(
                    "Office".into(),
                    23.8203,
                    90.4125,
                    1_000.0,
                    GeofenceTrigger::Leave,
                )
                .unwrap(),
            ),
        ];
        let en = fence_text(&watches, false);
        assert!(en.contains("Home") && en.contains("Office"), "{en}");
        assert!(en.contains("250 m") && en.contains("1.0 km"), "{en}");
        assert!(en.contains("arrive") && en.contains("leave"), "{en}");
        let bn = fence_text(&watches, true);
        assert!(bn.contains("পৌঁছালে") && bn.contains("ছাড়লে"), "{bn}");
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
            elevation_m: None,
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
                .as_chunks::<4>()
                .0
                .iter()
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
    fn elevation_profile_render_needs_two_heights_and_captions_en_bn() {
        let mut trail = LocationTrail::new();
        let point = |lat: f64, at: u64, elevation_m: Option<f64>| TrailPoint {
            lat,
            lon: 90.4125,
            accuracy_meters: 10.0,
            source: LocationSource::Gps,
            elevation_m,
            at_millis: at,
        };
        // No heights: nothing rendered, no flat sea-level line.
        trail.record(point(23.8103, 0, None));
        trail.record(point(23.8203, 60_000, None));
        assert!(elevation_profile_render(Some(&trail), false).is_none());
        assert!(elevation_profile_render(None, false).is_none());
        trail.record(point(23.8303, 120_000, Some(20.0)));
        // One height is still not a profile.
        assert!(elevation_profile_render(Some(&trail), false).is_none());
        trail.record(point(23.8403, 180_000, Some(85.0)));
        let en = elevation_profile_render(Some(&trail), false).unwrap();
        assert!(en.note.contains("Elevation ↑65 m"), "{}", en.note);
        assert!(en.note.contains("20–85 m"), "{}", en.note);
        assert!(en.note.contains("now 85 m"), "{}", en.note);
        assert!(en.note.contains("from 2 of 4 points"), "{}", en.note);
        assert!(en.note.contains("approximate"), "{}", en.note);
        let bn = elevation_profile_render(Some(&trail), true).unwrap();
        assert!(bn.note.contains("উচ্চতা"), "{}", bn.note);
        assert!(bn.note.contains("আনুমানিক"), "{}", bn.note);
    }

    #[test]
    fn geofence_editor_parses_label_radius_trigger() {
        // Defaults preserve the old panel behaviour.
        let editor = parse_geofence_editor("", 250, "", 2, false).unwrap();
        assert_eq!(editor.label, "here");
        assert_eq!(editor.radius_m, ARRIVAL_RADIUS_M);
        assert_eq!(editor.trigger, GeofenceTrigger::Both);
        // No chip selected: the panel default, not an error
        // for a radius the user never entered.
        let editor = parse_geofence_editor("", 0, "", 0, false).unwrap();
        assert_eq!(editor.radius_m, ARRIVAL_RADIUS_M);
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
        let err = parse_geofence_editor("", 250, "10", 2, true).err().unwrap();
        assert!(err.contains("২৫") || err.contains("25"), "{err}");
        assert!(parse_geofence_editor("", 250, "", 9, false).is_err());
        assert_eq!(radius_text(250.0, false), "250 m");
        assert_eq!(radius_text(5_000.0, false), "5.0 km");
        assert_eq!(trigger_text(GeofenceTrigger::Both, true), "পৌঁছালে + ছাড়লে");
    }

    #[test]
    fn saved_geofence_book_persists_receiver_only() {
        let conv = Uuid::now_v7();
        let other_conv = Uuid::now_v7();
        let saved = |peer: &str, label: &str, radius: f64, code: u8| SavedGeofence {
            id: Uuid::now_v7(),
            conversation_id: conv,
            peer_id: peer.to_string(),
            label: label.to_string(),
            lat: 23.8103,
            lon: 90.4125,
            radius_m: radius,
            trigger_code: code,
            created_millis: 1,
        };
        let mut book = GeofenceBook::default();
        let home = saved("peer-a", "Home", 250.0, 0);
        let home_id = home.id;
        assert!(book.add(home.clone()));
        // Exact duplicate (new id) is not stacked.
        assert!(!book.add(saved("peer-a", "Home", 250.0, 0)));
        // Same place for another peer / another label coexists.
        assert!(book.add(saved("peer-b", "Home", 250.0, 0)));
        assert!(book.add(saved("peer-a", "Office", 1_000.0, 1)));
        // Invalid entries never arm.
        assert!(!book.add(saved("peer-a", "Tiny", 10.0, 0)));
        assert!(!book.add(saved("peer-a", "Bad", 250.0, 9)));
        assert_eq!(book.for_peer(conv, "peer-a").len(), 2);
        assert_eq!(book.for_peer(other_conv, "peer-a").len(), 0);
        // DTO round-trips through JSON (the encrypted-store
        // payload shape) keeping the stable id, and rebuilds
        // a core fence with that id for reattachment.
        let json = serde_json::to_string(&book).unwrap();
        let back: GeofenceBook = serde_json::from_str(&json).unwrap();
        assert_eq!(back, book);
        let fence = back.for_peer(conv, "peer-a")[0].to_fence().unwrap();
        assert_eq!(fence.id, home_id);
        assert_eq!(fence.trigger, GeofenceTrigger::Arrive);
        // Sanitising drops corrupted/duplicate entries.
        let mut dirty = back.clone();
        dirty.fences.push(saved("peer-a", "Tiny", 10.0, 0));
        dirty.fences.push(home);
        assert_eq!(dirty.sanitised().fences.len(), 3);
        // Remove one, clear the conversation.
        assert!(book.remove(home_id));
        assert!(!book.remove(home_id));
        assert_eq!(book.clear_conversation(conv), 2);
        assert_eq!(book.fences.len(), 0);
    }
    #[test]
    fn saved_trail_book_is_opt_in_and_off_deletes_all() {
        let conv = Uuid::now_v7();
        let share = Uuid::now_v7();
        let saved = |points: Vec<SavedTrailPoint>| SavedTrail {
            share_id: share,
            conversation_id: conv,
            peer_id: "peer-a".to_string(),
            is_mine: false,
            points,
            total_distance_m: 1_100.0,
            received: 2,
            share_expires_millis: 999_999,
            updated_millis: 10,
            imported: false,
            imported_name: None,
        };
        let point = |lat: f64, at: u64| SavedTrailPoint {
            lat,
            lon: 90.4125,
            accuracy_meters: 10.0,
            source_code: 0,
            elevation_m: None,
            at_millis: at,
        };
        // Default off: upsert writes nothing.
        let mut book = TrailBook::default();
        assert!(!book.enabled);
        assert!(!book.upsert(saved(vec![point(23.8103, 0)])));
        assert_eq!(book.trails.len(), 0);
        // Opt in: snapshot saves, unchanged points skip,
        // a new kept point replaces the same share's row.
        book.enabled = true;
        assert!(book.upsert(saved(vec![point(23.8103, 0)])));
        assert!(!book.upsert(saved(vec![point(23.8103, 0)])));
        assert!(book.upsert(saved(vec![point(23.8103, 0), point(23.8203, 120_000)])));
        assert_eq!(book.trails.len(), 1);
        assert_eq!(book.trails[0].points.len(), 2);
        // DTO round-trips through JSON (the encrypted-store
        // payload shape) and rebuilds a core trail.
        let json = serde_json::to_string(&book).unwrap();
        let back: TrailBook = serde_json::from_str(&json).unwrap();
        assert_eq!(back, book);
        assert_eq!(back.trails[0].to_trail().unwrap().points().len(), 2);
        // Corrupted entries are sanitised out; a disabled
        // book purges any trails it somehow holds.
        let mut dirty = back.clone();
        let mut corrupt = saved(vec![point(91.0, 0)]);
        corrupt.share_id = Uuid::now_v7();
        dirty.trails.push(corrupt);
        assert_eq!(dirty.sanitised().trails.len(), 1);
        let mut off = back.clone();
        off.enabled = false;
        assert_eq!(off.sanitised().trails.len(), 0);
        // Remove one, then off deletes everything.
        assert!(book.remove(share));
        assert!(!book.remove(share));
        assert!(book.upsert(saved(vec![point(23.8103, 0)])));
        assert_eq!(book.disable_and_clear(), 1);
        assert!(!book.enabled);
        assert_eq!(book.trails.len(), 0);
    }
    #[test]
    fn gpx_options_default_private_and_refuse_unknown_codes() {
        // Panel defaults: area, no times, 250 m trim.
        let options = parse_gpx_options(1, false, 250, false).unwrap();
        assert_eq!(options, GpxExportOptions::default());
        assert!(gpx_privacy_summary(options, false).contains("area ~500 m"));
        assert!(gpx_privacy_summary(options, false).contains("no times"));
        assert!(gpx_privacy_summary(options, true).contains("সময় ছাড়া"));
        // Exact + times + keep ends only when chosen.
        let exact = parse_gpx_options(0, true, 0, false).unwrap();
        assert_eq!(exact.precision, SharePrecision::Exact);
        assert!(exact.include_timestamps);
        assert_eq!(exact.trim_ends_m, 0.0);
        // Unknown codes never fall back to exact/untrimmed.
        assert!(parse_gpx_options(9, false, 250, false).is_err());
        assert!(parse_gpx_options(1, false, 500, true).is_err());
        assert_eq!(GPX_FILE_NAME, "aether-location-trail.gpx");
    }

    #[test]
    fn gpx_import_saves_encrypted_row_and_status_en_bn() {
        use aether_messaging::location_trail::gpx_to_trail;
        let gpx = r#"<gpx version="1.1"><trk><name>Walk</name><trkseg>
            <trkpt lat="23.8103" lon="90.4125"><time>2026-12-19T00:00:00Z</time></trkpt>
            <trkpt lat="23.8203" lon="90.4125"><time>2026-12-19T00:02:00Z</time></trkpt>
            </trkseg></trk></gpx>"#;
        let import = gpx_to_trail(gpx, 999).unwrap();
        let conv = Uuid::now_v7();
        let saved = saved_imported_trail(conv, "me", &import, 1_000);
        assert!(saved.imported);
        assert_eq!(saved.imported_name.as_deref(), Some("Walk"));
        assert_eq!(saved.conversation_id, conv);
        assert!(saved.to_trail().is_some());
        // Importing is the opt-in: saving turns on, and
        // turning it off deletes the import like any
        // saved trail.
        let mut book = TrailBook::default();
        assert!(!book.enabled);
        assert!(book.add_imported(saved));
        assert!(book.enabled);
        assert_eq!(book.trails.len(), 1);
        assert_eq!(book.disable_and_clear(), 1);
        // Status: counts/distance/name, EN and BN, no coords.
        let en = gpx_import_status(&import, false);
        assert!(en.contains("2 points"), "{en}");
        assert!(en.contains("Walk"), "{en}");
        assert!(en.contains("Nothing was uploaded"), "{en}");
        assert!(!en.contains("23.81"), "{en}");
        let bn = gpx_import_status(&import, true);
        assert!(bn.contains("GPX আনা হয়েছে"), "{bn}");
        assert!(gpx_import_error_text(&GpxImportError::UnsafeXml, false).contains("refused"));
        assert!(gpx_import_error_text(&GpxImportError::NotGpx, true).contains("GPX নয়"));
    }
}
