//! Platform media capture: camera and screen.
//!
//! Real backends behind the `VideoCapture` / `ScreenCapture` traits:
//!
//! - Camera: `NokhwaCamera` via the `nokhwa` crate (V4L2 on Linux,
//!   `AVFoundation` on macOS, `MediaFoundation` on Windows).
//!   On Android, `AndroidCamera` via the native Camera2 NDK API
//!   (`android_camera.rs`): `nokhwa` ships no Android bindings
//!   and the `ndk` crate has no camera module, so the NDK
//!   `ACameraManager` / `AImageReader` FFI is used directly.
//!   Frames are decoded from the camera's native format to
//!   RGBA8888, and the returned `VideoFrame` records
//!   `format = "RGBA"`.
//! - Screen: `XcapScreen` via the `xcap` crate on desktop.
//!   On Android, screen capture is `MediaProjection`, which needs a
//!   Java activity for the user-consent intent: the Rust side is
//!   `ChannelScreenCapture` below, fed with frames by the
//!   `MediaProjection` bridge in `aether-app` (`android.rs`).
//!
//! When no camera or monitor exists, construction / start return
//! `CaptureError::Unavailable` carrying the underlying library's
//! error text — the caller can surface that honestly instead of
//! receiving a fake frame.

use std::fmt::Debug;
use std::sync::mpsc;

#[cfg(not(target_os = "android"))]
use nokhwa::pixel_format::{FormatDecoder, RgbAFormat};
#[cfg(not(target_os = "android"))]
use nokhwa::utils::{ApiBackend, CameraFormat, CameraIndex, RequestedFormat, RequestedFormatType};
#[cfg(not(target_os = "android"))]
use nokhwa::{Camera, query};

use crate::video::VideoFrame;

/// Largest capture dimension / pixel count accepted. Call
/// video tops out at 4K; 8K pixels is generous headroom for a
/// desktop screen, and anything beyond it is a misbehaving
/// backend asking for an unbounded RGBA allocation.
const MAX_CAPTURE_DIMENSION: u32 = 7680;
const MAX_CAPTURE_PIXELS: u64 = 7680 * 4320;
const MAX_CAPTURE_FPS: u32 = 240;

fn validate_capture_request(width: u32, height: u32, fps: u32) -> Result<(), CaptureError> {
    if width == 0
        || height == 0
        || width > MAX_CAPTURE_DIMENSION
        || height > MAX_CAPTURE_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_CAPTURE_PIXELS
        || fps == 0
        || fps > MAX_CAPTURE_FPS
    {
        return Err(CaptureError::Unavailable(format!(
            "invalid capture request {width}x{height}@{fps}"
        )));
    }
    Ok(())
}

/// A frame whose byte length does not match its claimed
/// RGBA dimensions must never reach the encoder / preview.
fn validate_rgba_frame(frame: &VideoFrame) -> Result<(), CaptureError> {
    let expected = u64::from(frame.width)
        .checked_mul(u64::from(frame.height))
        .and_then(|pixels| pixels.checked_mul(4));
    if frame.width == 0
        || frame.height == 0
        || frame.width > MAX_CAPTURE_DIMENSION
        || frame.height > MAX_CAPTURE_DIMENSION
        || u64::from(frame.width) * u64::from(frame.height) > MAX_CAPTURE_PIXELS
        || expected != u64::try_from(frame.data.len()).ok()
    {
        return Err(CaptureError::Device(format!(
            "capture frame shape mismatch: {}x{} with {} bytes",
            frame.width,
            frame.height,
            frame.data.len()
        )));
    }
    Ok(())
}

/// Capture errors.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// No capture device is available, or it could not be opened.
    /// The message is the underlying library's error text.
    #[error("capture unavailable: {0}")]
    Unavailable(String),
    /// The capture device reported an error while running.
    #[error("capture device error: {0}")]
    Device(String),
}

/// Startup state of one native Camera2 capture session, shared
/// between the Android backend (`android_camera.rs`, which feeds
/// it from the C callbacks) and host tests.
///
/// This exists because the NDK session callbacks do **not**
/// include a "session configured, ready to accept requests"
/// signal, and mistaking one of them for it breaks startup
/// outright — that is exactly what happened to the QR scanner:
/// `AndroidCamera::start` waited up to 2 s for `onReady` before
/// submitting any request, and the session "never became ready".
///
/// The NDK reference
/// (`ACameraCaptureSession_stateCallbacks`) defines the three
/// callbacks as:
///
/// - `onActive` — "called when the session starts actively
///   processing capture requests";
/// - `onReady` — "called every time the session has no more
///   capture requests to process", i.e. only after requests that
///   were submitted have all finished, "and no repeating request
///   or burst is set up";
/// - `onClosed` — called when the session is closed.
///
/// So `onReady` can only fire *after* capture requests have been
/// submitted and drained. Waiting for it before submitting the
/// first (repeating) request waits for an event whose
/// precondition is the very thing being waited on — on a device
/// whose HAL never fires it spuriously at configuration time, it
/// never fires at all. The correct contract, matching the NDK
/// camera samples (which mark the session ready as soon as
/// `ACameraDevice_createCaptureSession` returns and then call
/// `ACameraCaptureSession_setRepeatingRequest` immediately), is:
///
/// - the session is submittable the moment
///   `ACameraDevice_createCaptureSession` returns `ACAMERA_OK`
///   with a non-null session — [`Self::can_submit_request`];
/// - `onActive` / `onReady` are informational only (streaming /
///   idle), and never gate startup;
/// - the first frame arriving through the image reader is the
///   real proof the camera is streaming; the scan/call loop
///   already polls for it with its own timeout, so `start` must
///   return as soon as the repeating request is accepted instead
///   of blocking on a callback;
/// - a device error or a session close is the only failure
///   signal, reported by [`Self::failure_reason`].
#[derive(Debug, Default)]
pub struct CaptureSessionState {
    /// `ACameraDevice_createCaptureSession` returned OK.
    session_created: bool,
    /// Whether the session is processing requests (`onActive`)
    /// or drained and idle (`onReady`). One enum, not two
    /// bools: the two callbacks are mutually exclusive states
    /// of the same session.
    activity: SessionActivity,
    /// `onClosed` fired: the session is gone.
    closed: bool,
    /// Last device error (`onDisconnected` / `onError`), if any.
    device_error: Option<String>,
}

/// Whether a capture session is processing requests, idle, or
/// neither yet (before the first request, or after it closed).
/// `onActive` and `onReady` are the two transitions of this one
/// state, not independent flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SessionActivity {
    /// No request has been processed yet, or the session closed.
    #[default]
    Dormant,
    /// `onActive` fired: the session is processing requests.
    Active,
    /// `onReady` fired: the session drained all requests and is
    /// idle. Informational only; a repeating request means this
    /// stays false while streaming, which is normal.
    Idle,
}

impl CaptureSessionState {
    /// A fresh session: nothing created, no error.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `ACameraDevice_createCaptureSession` returned
    /// `ACAMERA_OK` with a non-null session. From this point the
    /// session accepts a repeating request.
    pub fn note_session_created(&mut self) {
        self.session_created = true;
    }

    /// Record an `onActive` callback.
    pub fn note_active(&mut self) {
        self.activity = SessionActivity::Active;
    }

    /// Record an `onReady` callback (session drained, idle).
    /// This never enables or disables submission; it only records
    /// that the session is momentarily idle.
    pub fn note_idle(&mut self) {
        self.activity = SessionActivity::Idle;
    }

    /// Record an `onClosed` callback.
    pub fn note_closed(&mut self) {
        self.closed = true;
        self.activity = SessionActivity::Dormant;
    }

    /// Record a device failure (`onDisconnected` / `onError`).
    pub fn note_device_error(&mut self, error: String) {
        // Bounded: this string can originate in a platform
        // callback and is cloned on every failure check.
        let mut error = error;
        error.truncate(256);
        self.device_error = Some(error);
    }

    /// Whether a capture request may be submitted right now: the
    /// session was created, it has not been closed, and the device
    /// has not errored. Deliberately independent of `onActive`
    /// and `onReady` — neither callback is a precondition for the
    /// first request.
    #[must_use]
    pub fn can_submit_request(&self) -> bool {
        self.session_created && !self.closed && self.device_error.is_none()
    }

    /// Why this session can no longer produce frames, if it
    /// cannot: the device error, or a session close. `None` while
    /// the session is usable (or not yet created — creation
    /// failure is reported by the caller, not here).
    #[must_use]
    pub fn failure_reason(&self) -> Option<String> {
        if let Some(error) = &self.device_error {
            Some(error.clone())
        } else if self.closed {
            Some("capture session closed".to_string())
        } else {
            None
        }
    }

    /// Whether `onActive` has fired since the last reset.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.activity == SessionActivity::Active
    }

    /// Whether `onReady` has fired since the last reset.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.activity == SessionActivity::Idle
    }

    /// Whether `onClosed` has fired since the last reset.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Forget everything (teardown / retry): the next `start`
    /// begins from a fresh session.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Camera capture.
pub trait VideoCapture: Send {
    /// Start capturing at the requested size/fps.
    /// Returns an error if the device cannot do it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn start(&mut self, width: u32, height: u32, fps: u32) -> Result<(), CaptureError>;
    /// Grab the next frame, if one is ready.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError>;
    /// Stop capturing.
    fn stop(&mut self);
    /// Clockwise rotation, in degrees, to apply to delivered
    /// frames so they are upright when the device is in its
    /// natural (portrait) orientation. Phone camera sensors are
    /// mounted landscape (back sensors typically report 90), and
    /// Camera2 image-reader buffers arrive in sensor orientation,
    /// so an Android back-camera frame shown as-is is sideways
    /// in a portrait UI — the QR scanner preview bug. Desktop
    /// cameras deliver upright frames, hence the 0 default.
    fn upright_rotation_degrees(&self) -> i32 {
        0
    }
}

/// Normalize a camera sensor-orientation characteristic to the
/// right-angle clockwise rotation that makes frames upright in
/// the device's natural orientation. The characteristic is
/// specified as 0/90/180/270; anything else is a broken HAL
/// report and yields 0 (show the frame as delivered) rather
/// than a guessed rotation.
#[must_use]
pub fn normalize_sensor_orientation(degrees: i32) -> i32 {
    match degrees.rem_euclid(360) {
        90 => 90,
        180 => 180,
        270 => 270,
        _ => 0,
    }
}

/// Pick the supported stream size nearest to a request.
///
/// Camera2 does **not** scale to an arbitrary `AImageReader`
/// size: the reader size must be one of the camera's
/// `ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS` output
/// sizes for the format, or session configuration can fail on
/// the HAL. The Android backend therefore negotiates here
/// instead of handing the request through unchecked (the old
/// "the camera scales to it" assumption).
///
/// Preference order: an exact match; otherwise the largest
/// size that fits inside the request in both dimensions
/// (never more pixels than the caller budgeted for — call
/// encode and the frame callback's RGBA conversion are sized
/// by it), ties broken by aspect-ratio closeness; otherwise
/// (every supported size is larger than the request) the
/// smallest supported size, so capture still starts and the
/// delivered `VideoFrame` honestly reports its real size.
/// `None` when no usable size is reported, in which case the
/// caller falls back to the requested size (a HAL that
/// reports nothing is no worse off than before this check).
#[must_use]
pub fn pick_supported_camera_size(
    supported: &[(u32, u32)],
    width: u32,
    height: u32,
) -> Option<(u32, u32)> {
    let mut fitting: Option<(u32, u32)> = None;
    let mut smallest: Option<(u32, u32)> = None;
    for &(w, h) in supported {
        if w == 0
            || h == 0
            || w > MAX_CAPTURE_DIMENSION
            || h > MAX_CAPTURE_DIMENSION
            || u64::from(w) * u64::from(h) > MAX_CAPTURE_PIXELS
        {
            continue;
        }
        if w == width && h == height {
            return Some((w, h));
        }
        // Aspect closeness as a cross-multiplied difference;
        // smaller is closer. Only a tie-break, never the
        // primary key: resolution is what the caller asked
        // for, and frames are delivered at their real size,
        // never stretched to the request.
        let aspect_diff = |cand: (u32, u32)| {
            (i64::from(cand.0) * i64::from(height) - i64::from(cand.1) * i64::from(width))
                .unsigned_abs()
        };
        if w <= width && h <= height {
            let better = match fitting {
                None => true,
                Some(best) => {
                    let area = u64::from(w) * u64::from(h);
                    let best_area = u64::from(best.0) * u64::from(best.1);
                    area > best_area
                        || (area == best_area && aspect_diff((w, h)) < aspect_diff(best))
                }
            };
            if better {
                fitting = Some((w, h));
            }
        }
        let better_smallest = match smallest {
            None => true,
            Some(best) => {
                let area = u64::from(w) * u64::from(h);
                let best_area = u64::from(best.0) * u64::from(best.1);
                area < best_area || (area == best_area && aspect_diff((w, h)) < aspect_diff(best))
            }
        };
        if better_smallest {
            smallest = Some((w, h));
        }
    }
    fitting.or(smallest)
}

/// How long a started camera may produce no first frame
/// before it is declared dead. Session creation succeeding
/// is not proof of streaming: a HAL that accepted an
/// unsupported reader size (or wedged configuring) can
/// simply never deliver, and without this bound the QR
/// scan polls a frozen preview for its full 60 s and a
/// call shows black forever. 5 s is far beyond a healthy
/// first frame (tens of ms, ~1 s on a slow HAL) and far
/// below any user-visible hang.
pub const CAMERA_FIRST_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a streaming camera may go without a frame
/// before it is declared stalled. At any real frame rate
/// (15-60 fps) 5 s of silence is a frozen HAL, not a slow
/// frame; the caller stops and reopens the source instead
/// of previewing/encoding a dead stream indefinitely.
pub const CAMERA_FRAME_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Why the camera frame watchdog fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraWatchdog {
    /// No frame arrived within
    /// [`CAMERA_FIRST_FRAME_TIMEOUT`] of `start`.
    FirstFrameTimeout,
    /// Frames were flowing, then none arrived within
    /// [`CAMERA_FRAME_STALL_TIMEOUT`].
    FrameStall,
}

/// Pure watchdog decision for a started camera with no
/// frame ready right now: `since_start` is the age of the
/// stream, `since_last_frame` the age of the newest
/// delivered frame (`None` before the first). Callers
/// check for a queued frame first, so a caller that
/// paused polling while frames queued never trips this.
#[must_use]
pub fn camera_watchdog(
    since_start: std::time::Duration,
    since_last_frame: Option<std::time::Duration>,
) -> Option<CameraWatchdog> {
    match since_last_frame {
        None if since_start >= CAMERA_FIRST_FRAME_TIMEOUT => {
            Some(CameraWatchdog::FirstFrameTimeout)
        }
        Some(age) if age >= CAMERA_FRAME_STALL_TIMEOUT => Some(CameraWatchdog::FrameStall),
        _ => None,
    }
}

/// Screen capture (for screen sharing).
pub trait ScreenCapture: Send {
    /// Start capturing the primary display at the requested fps.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn start(&mut self, fps: u32) -> Result<(), CaptureError>;
    /// Grab the next screen frame, if one is ready.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError>;
    /// Stop capturing.
    fn stop(&mut self);
}

/// Adapts a [`ScreenCapture`] to the [`VideoCapture`] interface.
/// Screen capture has no size to negotiate: `start` ignores
/// width/height and forwards only the fps. Used by the media
/// pipeline so one video loop can switch between camera and
/// screen sharing.
pub struct ScreenCaptureAdapter {
    inner: Box<dyn ScreenCapture>,
}

impl ScreenCaptureAdapter {
    /// Wrap a screen capturer.
    #[must_use]
    pub fn new(inner: Box<dyn ScreenCapture>) -> Self {
        Self { inner }
    }
}

impl VideoCapture for ScreenCaptureAdapter {
    fn start(&mut self, _width: u32, _height: u32, fps: u32) -> Result<(), CaptureError> {
        self.inner.start(fps)
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        self.inner.next_frame()
    }

    fn stop(&mut self) {
        self.inner.stop();
    }
}

#[cfg(not(target_os = "android"))]
/// Pick the supported camera format closest to the requested one.
///
/// Scores by resolution distance first (weighted), then frame-rate
/// distance, so a camera that cannot do the exact request negotiates
/// down to the nearest size it reports instead of failing.
fn closest_format(
    formats: &[CameraFormat],
    width: u32,
    height: u32,
    fps: u32,
) -> Option<CameraFormat> {
    let mut best: Option<(u64, CameraFormat)> = None;
    for format in formats {
        if !RgbAFormat::FORMATS.contains(&format.format()) {
            continue;
        }
        let res = format.resolution();
        if res.x() == 0
            || res.y() == 0
            || res.x() > MAX_CAPTURE_DIMENSION
            || res.y() > MAX_CAPTURE_DIMENSION
            || u64::from(res.x()) * u64::from(res.y()) > MAX_CAPTURE_PIXELS
        {
            continue;
        }
        let dw = u64::from(res.x().abs_diff(width));
        let dh = u64::from(res.y().abs_diff(height));
        let dfps = u64::from(format.frame_rate().abs_diff(fps));
        let score = (dw + dh) * 1000 + dfps;
        let replace = best
            .as_ref()
            .is_none_or(|(best_score, _)| score < *best_score);
        if replace {
            best = Some((score, *format));
        }
    }
    best.map(|(_, format)| format)
}

#[cfg(not(target_os = "android"))]
/// Real camera capture via `nokhwa`.
///
/// Frames are RGBA8888 bytes decoded from whatever native format
/// the camera delivers (MJPEG, YUYV, NV12, raw RGB/BGR); the frame
/// records `format = "RGBA"` and the negotiated width/height.
pub struct NokhwaCamera {
    index: u32,
    camera: Option<Camera>,
    started: bool,
    width: u32,
    height: u32,
}

#[cfg(not(target_os = "android"))]
impl Debug for NokhwaCamera {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NokhwaCamera")
            .field("index", &self.index)
            .field("started", &self.started)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

#[cfg(not(target_os = "android"))]
impl NokhwaCamera {
    /// Open the camera at `index`.
    ///
    /// This opens the device handle but does not start streaming;
    /// call `start` to negotiate a format and begin.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` with the underlying
    /// error text when no camera exists at that index.
    pub fn new(index: u32) -> Result<Self, CaptureError> {
        let requested = RequestedFormat::new::<RgbAFormat>(RequestedFormatType::None);
        let camera = Camera::new(CameraIndex::Index(index), requested)
            .map_err(|e| CaptureError::Unavailable(e.to_string()))?;
        Ok(Self {
            index,
            camera: Some(camera),
            started: false,
            width: 0,
            height: 0,
        })
    }

    /// The camera index this instance was opened with.
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }
}

#[cfg(not(target_os = "android"))]
impl VideoCapture for NokhwaCamera {
    fn start(&mut self, width: u32, height: u32, fps: u32) -> Result<(), CaptureError> {
        validate_capture_request(width, height, fps)?;
        let camera = self
            .camera
            .as_mut()
            .ok_or_else(|| CaptureError::Unavailable("camera was closed".to_string()))?;
        if camera.is_stream_open() {
            let _ = camera.stop_stream();
        }
        let formats = camera
            .compatible_camera_formats()
            .map_err(|e| CaptureError::Unavailable(e.to_string()))?;
        if formats.is_empty() {
            return Err(CaptureError::Unavailable(
                "camera reports no compatible formats".to_string(),
            ));
        }
        let chosen = closest_format(&formats, width, height, fps).ok_or_else(|| {
            CaptureError::Unavailable("camera reports no format decodable to RGBA".to_string())
        })?;
        let wanted = [chosen.format()];
        let request = RequestedFormat::with_formats(RequestedFormatType::Exact(chosen), &wanted);
        let negotiated = camera
            .set_camera_requset(request)
            .map_err(|e| CaptureError::Unavailable(e.to_string()))?;
        camera
            .open_stream()
            .map_err(|e| CaptureError::Unavailable(e.to_string()))?;
        let res = negotiated.resolution();
        self.width = res.x();
        self.height = res.y();
        self.started = true;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        if !self.started {
            return Ok(None);
        }
        let camera = self
            .camera
            .as_mut()
            .ok_or_else(|| CaptureError::Device("camera was closed".to_string()))?;
        let buffer = camera
            .frame()
            .map_err(|e| CaptureError::Device(e.to_string()))?;
        let resolution = buffer.resolution();
        let image = buffer
            .decode_image::<RgbAFormat>()
            .map_err(|e| CaptureError::Device(e.to_string()))?;
        let frame = VideoFrame {
            width: resolution.x(),
            height: resolution.y(),
            format: "RGBA".to_string(),
            data: image.into_raw(),
        };
        validate_rgba_frame(&frame)?;
        Ok(Some(frame))
    }

    fn stop(&mut self) {
        self.started = false;
        if let Some(camera) = self.camera.as_mut()
            && camera.is_stream_open()
        {
            let _ = camera.stop_stream();
        }
    }
}

/// Real screen capture via `xcap`.
///
/// `start` selects the primary monitor (falling back to the first
/// monitor listed). Each frame is a fresh `capture_image()` call,
/// so the returned frame is the screen as it is right now; the
/// frame records `format = "RGBA"` with the image's width/height.
///
/// Only the monitor's numeric id is stored here, and the live
/// `xcap::Monitor` is re-resolved from `Monitor::all()` on every
/// frame. Holding a `Monitor` directly would make this struct
/// non-`Send` on Windows, where a monitor wraps an `HMONITOR`
/// (`*mut c_void`), while `ScreenCapture` requires `Send`.
pub struct XcapScreen {
    monitor_id: Option<u32>,
    fps: u32,
    stopped: bool,
}

impl Debug for XcapScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XcapScreen")
            .field("fps", &self.fps)
            .field("stopped", &self.stopped)
            .field("has_monitor", &self.monitor_id.is_some())
            .finish()
    }
}

#[cfg(not(target_os = "android"))]
/// Select the id of the primary monitor, falling back to the first
/// monitor listed.
fn select_primary_monitor_id() -> Result<u32, CaptureError> {
    let monitors = xcap::Monitor::all().map_err(|e| CaptureError::Unavailable(e.to_string()))?;
    for monitor in &monitors {
        if monitor.is_primary().unwrap_or(false) {
            return monitor
                .id()
                .map_err(|e| CaptureError::Unavailable(e.to_string()));
        }
    }
    monitors
        .into_iter()
        .next()
        .ok_or_else(|| CaptureError::Unavailable("no monitors found".to_string()))?
        .id()
        .map_err(|e| CaptureError::Unavailable(e.to_string()))
}

#[cfg(not(target_os = "android"))]
/// Re-resolve the live `xcap::Monitor` for a stored monitor id.
/// Monitors can be unplugged between frames, so a stored id may
/// stop resolving; that is reported as a device error, never faked.
fn resolve_monitor(monitor_id: u32) -> Result<xcap::Monitor, CaptureError> {
    let monitors = xcap::Monitor::all().map_err(|e| CaptureError::Device(e.to_string()))?;
    monitors
        .into_iter()
        .find(|monitor| monitor.id().is_ok_and(|id| id == monitor_id))
        .ok_or_else(|| CaptureError::Device(format!("monitor {monitor_id} is no longer available")))
}

#[cfg(not(target_os = "android"))]
impl XcapScreen {
    /// Create a screen capturer bound to the primary monitor.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` with the underlying
    /// error text when no monitor is available.
    pub fn new() -> Result<Self, CaptureError> {
        Ok(Self {
            monitor_id: Some(select_primary_monitor_id()?),
            fps: 0,
            stopped: false,
        })
    }

    /// Whether `stop` has been called since the last `start`.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }
}

#[cfg(not(target_os = "android"))]
impl ScreenCapture for XcapScreen {
    fn start(&mut self, fps: u32) -> Result<(), CaptureError> {
        validate_capture_request(1, 1, fps)?;
        self.monitor_id =
            Some(select_primary_monitor_id().or_else(|err| self.monitor_id.take().ok_or(err))?);
        self.fps = fps;
        self.stopped = false;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        if self.stopped {
            return Ok(None);
        }
        let Some(monitor_id) = self.monitor_id else {
            return Ok(None);
        };
        let monitor = resolve_monitor(monitor_id)?;
        let image = monitor
            .capture_image()
            .map_err(|e| CaptureError::Device(e.to_string()))?;
        let frame = VideoFrame {
            width: image.width(),
            height: image.height(),
            format: "RGBA".to_string(),
            data: image.into_raw(),
        };
        validate_rgba_frame(&frame)?;
        Ok(Some(frame))
    }

    fn stop(&mut self) {
        // `capture_image()` is stateless, so there is no stream to
        // tear down; stopping only records that frames must stop.
        self.stopped = true;
    }
}

/// Open the camera at `index` as a boxed `VideoCapture`.
///
/// # Errors
///
/// Returns `CaptureError::Unavailable` when no camera exists at
/// that index.
#[cfg(not(target_os = "android"))]
pub fn create_camera(index: u32) -> Result<Box<dyn VideoCapture>, CaptureError> {
    Ok(Box::new(NokhwaCamera::new(index)?))
}

/// Open the camera at `index` as a boxed `VideoCapture`, via the
/// native Camera2 NDK API (`android_camera.rs`).
///
/// # Errors
///
/// Returns `CaptureError::Unavailable` when no camera exists at
/// that index.
#[cfg(target_os = "android")]
pub fn create_camera(index: u32) -> Result<Box<dyn VideoCapture>, CaptureError> {
    Ok(Box::new(crate::android_camera::AndroidCamera::new(index)?))
}

/// Open the back-facing camera as a boxed `VideoCapture`, for
/// uses that point the phone at something else — the QR scanner
/// (`aether-app`'s `qr_scan`), which reads a code off another
/// phone's screen. On Android this is
/// [`crate::android_camera::AndroidCamera::new_back`]: index 0 is
/// hardwired to the front camera, so the back camera needs its own
/// constructor. On desktop `nokhwa` reports no lens facing, so
/// this is the default camera (index 0).
///
/// # Errors
///
/// Returns `CaptureError::Unavailable` when the device reports no
/// cameras, or the back camera cannot be opened.
#[cfg(target_os = "android")]
pub fn create_camera_back() -> Result<Box<dyn VideoCapture>, CaptureError> {
    Ok(Box::new(crate::android_camera::AndroidCamera::new_back()?))
}

/// Open the back-facing camera as a boxed `VideoCapture`, for
/// uses that point the phone at something else — the QR scanner
/// (`aether-app`'s `qr_scan`), which reads a code off another
/// phone's screen. On desktop `nokhwa` reports no lens facing, so
/// this is the default camera (index 0).
///
/// # Errors
///
/// Returns `CaptureError::Unavailable` when no camera exists.
#[cfg(not(target_os = "android"))]
pub fn create_camera_back() -> Result<Box<dyn VideoCapture>, CaptureError> {
    create_camera(0)
}

/// Open the primary monitor as a boxed `ScreenCapture`.
///
/// # Errors
///
/// Returns `CaptureError::Unavailable` when no monitor is
/// available.
#[cfg(not(target_os = "android"))]
pub fn create_screen_capture() -> Result<Box<dyn ScreenCapture>, CaptureError> {
    Ok(Box::new(XcapScreen::new()?))
}

/// Open screen capture on Android: not possible from this crate
/// alone, because MediaProjection needs a Java activity for the
/// user-consent intent. Use the MediaProjection bridge in
/// `aether-app` (`android::start_android_screen_capture`), which
/// returns a frame channel for [`ChannelScreenCapture`].
///
/// # Errors
///
/// Always returns `CaptureError::Unavailable` on Android.
#[cfg(target_os = "android")]
pub fn create_screen_capture() -> Result<Box<dyn ScreenCapture>, CaptureError> {
    Err(CaptureError::Unavailable(
        "Android screen capture needs the MediaProjection bridge in aether-app (android::start_android_screen_capture); it cannot start from the media crate alone"
            .to_string(),
    ))
}

/// Screen capture fed by a channel of frames, for sources that
/// deliver frames from outside this crate: the Android
/// `MediaProjection` bridge (`aether-app`'s `android.rs`) pushes
/// decoded RGBA frames into the channel, and this struct is the
/// `ScreenCapture` the call pipeline reads. A closed channel is
/// a device error, never a fake frame.
pub struct ChannelScreenCapture {
    receiver: mpsc::Receiver<VideoFrame>,
    started: bool,
}

impl Debug for ChannelScreenCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelScreenCapture")
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl ChannelScreenCapture {
    /// Create a screen capturer reading frames from `receiver`.
    #[must_use]
    pub fn new(receiver: mpsc::Receiver<VideoFrame>) -> Self {
        Self {
            receiver,
            started: false,
        }
    }
}

impl ScreenCapture for ChannelScreenCapture {
    fn start(&mut self, fps: u32) -> Result<(), CaptureError> {
        validate_capture_request(1, 1, fps)?;
        self.started = true;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        if !self.started {
            return Ok(None);
        }
        // Newest-wins, bounded: drain whatever queued behind a
        // slow consumer (stale screen frames are pure latency)
        // and drop shape-mismatched frames instead of handing
        // them to the encoder.
        let mut latest = None;
        for _ in 0..64 {
            match self.receiver.try_recv() {
                Ok(frame) => {
                    if validate_rgba_frame(&frame).is_ok() {
                        latest = Some(frame);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    return match latest {
                        Some(frame) => Ok(Some(frame)),
                        None => Err(CaptureError::Device(
                            "screen capture frame channel closed".to_string(),
                        )),
                    };
                }
            }
        }
        Ok(latest)
    }

    fn stop(&mut self) {
        self.started = false;
    }
}

/// Names of the cameras the system reports, in index order.
/// Empty when there are none; enumeration never fails.
#[must_use]
#[cfg(not(target_os = "android"))]
pub fn list_cameras() -> Vec<String> {
    let Ok(devices) = query(ApiBackend::Auto) else {
        return Vec::new();
    };
    devices
        .iter()
        .map(|info| match info.index().as_index() {
            Ok(index) => format!("{index}: {}", info.human_name()),
            Err(_) => info.human_name(),
        })
        .collect()
}

/// Names of the cameras the device reports, in index order (see
/// [`crate::android_camera::android_list_cameras`]). Empty when
/// there are none; enumeration never fails.
#[must_use]
#[cfg(target_os = "android")]
pub fn list_cameras() -> Vec<String> {
    crate::android_camera::android_list_cameras()
}

/// Names of the monitors the system reports. Empty when there are
/// none; enumeration never fails.
#[must_use]
#[cfg(not(target_os = "android"))]
pub fn list_screens() -> Vec<String> {
    let Ok(monitors) = xcap::Monitor::all() else {
        return Vec::new();
    };
    monitors
        .iter()
        .map(|monitor| {
            monitor
                .friendly_name()
                .or_else(|_| monitor.name())
                .unwrap_or_else(|_| "monitor".to_string())
        })
        .collect()
}

/// Android has no desktop monitors to list: screen sharing is
/// MediaProjection, not a monitor capture. Always empty.
#[must_use]
#[cfg(target_os = "android")]
pub fn list_screens() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "android"))]
    use nokhwa::utils::{FrameFormat, Resolution};

    #[test]
    fn sensor_orientation_normalizes_to_right_angles() {
        // Typical back sensor (90) and front sensor (270) pass
        // through; wrapped values normalize; a non-right-angle
        // HAL report is not guessed at.
        assert_eq!(normalize_sensor_orientation(90), 90);
        assert_eq!(normalize_sensor_orientation(270), 270);
        assert_eq!(normalize_sensor_orientation(0), 0);
        assert_eq!(normalize_sensor_orientation(180), 180);
        assert_eq!(normalize_sensor_orientation(-90), 270);
        assert_eq!(normalize_sensor_orientation(450), 90);
        assert_eq!(normalize_sensor_orientation(45), 0);
    }

    #[test]
    fn list_cameras_never_fails() {
        let cameras = list_cameras();
        assert!(cameras.iter().all(|name| !name.is_empty()));
    }

    #[test]
    fn list_screens_never_fails() {
        let screens = list_screens();
        assert!(screens.iter().all(|name| !name.is_empty()));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn missing_camera_reports_unavailable() {
        let result = NokhwaCamera::new(u32::MAX);
        match result {
            Ok(_) => {
                // A machine with a camera at this index would be
                // extraordinary; the open succeeding is not a failure.
            }
            Err(err) => {
                assert!(matches!(err, CaptureError::Unavailable(_)));
                assert_ne!(err.to_string(), "");
            }
        }
        assert!(matches!(
            create_camera(u32::MAX),
            Ok(_) | Err(CaptureError::Unavailable(_))
        ));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn screen_capture_reports_state_honestly() {
        // Headless machines have no monitor; desktops do. Either
        // outcome must be reported, never faked.
        match XcapScreen::new() {
            Ok(mut screen) => {
                assert!(screen.start(30).is_ok());
                assert!(!screen.is_stopped());
                screen.stop();
                assert!(screen.is_stopped());
                assert!(screen.next_frame().unwrap().is_none());
            }
            Err(err) => {
                assert!(matches!(err, CaptureError::Unavailable(_)));
                assert_ne!(err.to_string(), "");
            }
        }
    }

    #[test]
    fn screen_capture_is_send() {
        // Regression test for the Windows CI failure: `XcapScreen`
        // used to hold an `xcap::Monitor`, which on Windows wraps an
        // `HMONITOR` (`*mut c_void`) and is not `Send`, while the
        // `ScreenCapture` trait requires `Send`. Storing only the
        // monitor id keeps the struct `Send` on every platform.
        fn assert_send<T: Send>() {}
        #[cfg(not(target_os = "android"))]
        assert_send::<XcapScreen>();
        assert_send::<Box<dyn ScreenCapture>>();
    }

    #[test]
    fn session_usable_immediately_after_creation_without_on_ready() {
        // Regression test for the QR scanner's "capture session
        // never became ready" failure: `onReady` only fires after
        // submitted requests drain, so it must never gate the
        // first request. The session is submittable the moment
        // `createCaptureSession` returns OK — before `onActive`,
        // before `onReady`, before any frame.
        let mut state = CaptureSessionState::new();
        assert!(!state.can_submit_request());
        state.note_session_created();
        assert!(state.can_submit_request());
        assert_eq!(state.failure_reason(), None);
        // `onActive` and `onReady` change the informational flags
        // only; neither is needed for, nor revokes, submission.
        state.note_active();
        assert!(state.is_active());
        assert!(state.can_submit_request());
        state.note_idle();
        assert!(state.is_idle());
        assert!(!state.is_active());
        assert!(state.can_submit_request());
    }

    #[test]
    fn session_on_ready_alone_never_makes_it_submittable() {
        // `onReady` without a created session is meaningless: a
        // stray or spurious idle callback must not make `start`
        // believe a session exists.
        let mut state = CaptureSessionState::new();
        state.note_idle();
        assert!(!state.can_submit_request());
        state.note_active();
        assert!(!state.can_submit_request());
    }

    #[test]
    fn session_close_and_device_error_revoke_submission() {
        let mut state = CaptureSessionState::new();
        state.note_session_created();
        assert!(state.can_submit_request());
        state.note_device_error("camera error 3".to_string());
        assert!(!state.can_submit_request());
        assert_eq!(state.failure_reason().as_deref(), Some("camera error 3"));
        // A close is also a failure, reported once the device
        // error is cleared by a reset + fresh creation.
        state.reset();
        assert!(!state.can_submit_request());
        assert_eq!(state.failure_reason(), None);
        state.note_session_created();
        state.note_closed();
        assert!(state.is_closed());
        assert!(!state.can_submit_request());
        assert_eq!(
            state.failure_reason().as_deref(),
            Some("capture session closed")
        );
        // Reset restores a fresh session so a retry starts clean.
        state.reset();
        assert!(!state.is_closed());
        assert!(!state.is_active());
        assert!(!state.is_idle());
        assert_eq!(state.failure_reason(), None);
        state.note_session_created();
        assert!(state.can_submit_request());
    }

    #[test]
    fn channel_screen_capture_drops_stale_and_mismatched_frames() {
        let (tx, rx) = mpsc::channel();
        let mut screen = ChannelScreenCapture::new(rx);
        screen.start(30).unwrap();
        let frame = |fill: u8| VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![fill; 16],
        };
        tx.send(frame(1)).unwrap();
        tx.send(VideoFrame {
            width: 9999,
            height: 9999,
            format: "RGBA".to_string(),
            data: vec![0; 4],
        })
        .unwrap();
        tx.send(frame(2)).unwrap();
        assert_eq!(screen.next_frame().unwrap().unwrap().data, vec![2; 16]);
        assert!(screen.start(0).is_err());
        assert!(validate_capture_request(u32::MAX, u32::MAX, 30).is_err());
    }

    #[test]
    fn supported_camera_size_negotiates_down_to_a_real_size() {
        let supported = [
            (1920, 1080),
            (1280, 720),
            (640, 480),
            (640, 360),
            (320, 240),
            (0, 480),
            (99_999, 99_999),
        ];
        // Exact request is honoured.
        assert_eq!(
            pick_supported_camera_size(&supported, 640, 480),
            Some((640, 480))
        );
        // Unsupported request negotiates to the largest size
        // inside it, never above the caller's pixel budget.
        assert_eq!(
            pick_supported_camera_size(&supported, 800, 600),
            Some((640, 480))
        );
        assert_eq!(
            pick_supported_camera_size(&supported, 1280, 960),
            Some((1280, 720))
        );
        // Every supported size larger than the request: the
        // smallest one, so capture still starts.
        assert_eq!(
            pick_supported_camera_size(&supported, 160, 120),
            Some((320, 240))
        );
        // Nothing usable reported: caller falls back.
        assert_eq!(pick_supported_camera_size(&[], 640, 480), None);
        assert_eq!(
            pick_supported_camera_size(&[(0, 0), (99_999, 99_999)], 640, 480),
            None
        );
    }

    #[test]
    fn camera_watchdog_bounds_first_frame_and_stall() {
        use std::time::Duration;
        // Healthy startup: no frame yet, well inside bound.
        assert_eq!(camera_watchdog(Duration::from_secs(1), None), None);
        // Session accepted but HAL never delivers.
        assert_eq!(
            camera_watchdog(CAMERA_FIRST_FRAME_TIMEOUT, None),
            Some(CameraWatchdog::FirstFrameTimeout)
        );
        // Streaming normally.
        assert_eq!(
            camera_watchdog(Duration::from_secs(60), Some(Duration::from_millis(33))),
            None
        );
        // Was streaming, then froze.
        assert_eq!(
            camera_watchdog(Duration::from_secs(60), Some(CAMERA_FRAME_STALL_TIMEOUT)),
            Some(CameraWatchdog::FrameStall)
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn closest_format_prefers_nearest_resolution() {
        let formats = vec![
            CameraFormat::new(Resolution::new(1920, 1080), FrameFormat::YUYV, 30),
            CameraFormat::new(Resolution::new(640, 480), FrameFormat::YUYV, 30),
            CameraFormat::new(Resolution::new(1280, 720), FrameFormat::MJPEG, 15),
        ];
        let chosen = closest_format(&formats, 1280, 720, 30).unwrap();
        assert_eq!(chosen.resolution(), Resolution::new(1280, 720));
        assert_eq!(chosen.format(), FrameFormat::MJPEG);
    }
}
