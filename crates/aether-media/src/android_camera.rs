//! Android camera via the native Camera2 NDK API (`ndk-sys`
//! `ACameraManager` / `AImageReader`): the `VideoCapture` backend
//! used on Android, where `nokhwa` ships no bindings at all
//! (Linux/macOS/Windows only) and the `ndk` 0.9 crate has no
//! camera module — only the raw `ndk-sys` FFI does.
//!
//! The pipeline is entirely native, no Java class involved:
//! `ACameraManager_openCamera` opens the camera, an
//! `AImageReader` in `YUV_420_888` receives frames through a C
//! `onImageAvailable` callback, and each frame is converted to
//! RGBA8888 in Rust (BT.601 limited-range) before it is handed
//! to the caller as a `VideoFrame`.
//!
//! Session lifecycle — read this before touching `start`:
//! `ACameraDevice_createCaptureSession` configures the session
//! synchronously and returns `ACAMERA_OK` with a usable session;
//! the repeating request is submitted immediately after, with no
//! wait for any session callback. There is no NDK
//! "session configured" callback: `onReady` means only "the
//! session has no more capture requests to process", so it can
//! only fire *after* requests were submitted and drained, and
//! waiting for it before the first request deadlocks startup —
//! on the user's Android 16 phone it never fired within the old
//! 2 s wait, and every scan failed with "capture session never
//! became ready". `onActive` / `onReady` are therefore tracked
//! only as informational flags in [`crate::capture::CaptureSessionState`]
//! (which also encodes the rule that a created, unclosed,
//! unerrored session is submittable), and the first frame
//! arriving through the image reader is the real proof the
//! camera is streaming. `onClosed` is registered so teardown
//! can wait (bounded) for the session to actually finish closing
//! before its outputs are freed and a retry reopens the camera.
//!
//! Camera choice: index 0 is the front-facing camera when the
//! device has one (the self-view camera a call wants), otherwise
//! the first camera; higher indexes select by sorted camera id.
//! Frames are delivered at a size the camera actually
//! supports: Camera2 does not scale to an arbitrary reader
//! size, so `start` negotiates the request against
//! `ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS`
//! ([`crate::capture::pick_supported_camera_size`]) and the
//! delivered frame reports the negotiated size.
//!
//! This module is Android-only (`#[cfg(target_os = "android")]`
//! in `lib.rs`); it cannot be exercised on a host build, and
//! every failure is reported as `CaptureError::Unavailable` with
//! the NDK status instead of a fake frame.

use std::ffi::{CStr, CString, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

/// Largest camera frame accepted (call video tops out at 4K;
/// 8K pixels is headroom, beyond it is a misbehaving HAL
/// asking for an unbounded RGBA allocation in the callback).
const MAX_CAMERA_DIMENSION: i32 = 7680;
const MAX_CAMERA_PIXELS: i64 = 7680 * 4320;
const MAX_CAMERAS_LISTED: usize = 64;
/// How long the detached teardown reaper waits for a late
/// `onClosed` / in-flight callback before giving up and
/// intentionally leaking the transferred NDK objects rather
/// than freeing them under a possible HAL reference. The
/// camera device itself is closed before the reaper starts,
/// so this wait never holds the cameraserver claim.
const REAPER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

use ndk_sys as ffi;

use crate::capture::{
    CameraWatchdog, CaptureError, CaptureSessionState, VideoCapture, camera_watchdog,
    normalize_sensor_orientation, pick_supported_camera_size,
};
use crate::video::VideoFrame;

// `ndk-sys` 0.6 declares the `ACameraManager_*` / `AImageReader_*`
// FFI functions but never links their libraries: its `lib.rs` has
// `#[link]` attributes for `android`, `nativewindow`, `mediandk`
// (feature `media`), `jnigraphics`, `aaudio` (feature `audio`) and
// `sync` — and no `camera2ndk` link at all, under any feature.
// The Android NDK linker allows undefined symbols in a shared
// library, so the build succeeds, but the loader then fails at
// `dlopen` with `cannot locate symbol "ACameraManager_create"`
// (run #155's 14 MB APK crashed exactly this way on launch).
// Link the two libraries explicitly here so `libaether.so` carries
// `DT_NEEDED libcamera2ndk.so` and `libmediandk.so`. (`libaaudio.so`
// is already linked via the `ndk` crate's `audio` feature.)
#[cfg(target_os = "android")]
#[link(name = "camera2ndk")]
unsafe extern "C" {}

#[cfg(target_os = "android")]
#[link(name = "mediandk")]
unsafe extern "C" {}

/// NDK status "OK" (`ACAMERA_OK` / `AMEDIA_OK` are both 0).
/// `camera_status_t` and `media_status_t` are distinct newtypes
/// around `c_int`, so one trait covers both.
trait NdkStatus {
    /// The raw numeric status code.
    fn code(self) -> i32;
}

impl NdkStatus for ffi::camera_status_t {
    fn code(self) -> i32 {
        self.0
    }
}

impl NdkStatus for ffi::media_status_t {
    fn code(self) -> i32 {
        self.0
    }
}

/// Whether an NDK camera/media call succeeded (status `0`).
fn status_ok(status: impl NdkStatus) -> bool {
    status.code() == 0
}

/// Shared state between the C callbacks and the Rust owner.
/// The callbacks only touch this `Arc`; they never touch the
/// `AndroidCamera` struct itself.
struct Shared {
    /// Frames, newest-wins (bound 2; a slow consumer drops
    /// frames instead of growing a queue).
    frames_tx: Mutex<mpsc::SyncSender<VideoFrame>>,
    /// Whether callbacks may touch the camera objects.
    /// Cleared at teardown before anything is freed; a
    /// callback that starts after that returns immediately.
    accepting: AtomicBool,
    /// Callbacks currently executing. Teardown waits
    /// (bounded) for this to reach zero before freeing the
    /// session/device/reader they may be using.
    in_flight: AtomicUsize,
    /// Bumped at every teardown so a callback from a previous
    /// session cannot deliver frames / state into the next.
    generation: AtomicU64,
    /// Capture-session lifecycle, fed by the C callbacks below
    /// and read by `start` / `next_frame` / `teardown`. See
    /// [`CaptureSessionState`]: a created session is submittable
    /// immediately — `onReady` is an idle notification, never a
    /// start gate — and a device error or session close is the
    /// only failure signal.
    session: Mutex<CaptureSessionState>,
}

impl Shared {
    /// Borrow the shared state from a callback context pointer.
    ///
    /// # Safety
    ///
    /// `context` must be the `Arc::into_raw` pointer handed to
    /// the callbacks by `AndroidCamera::new`, valid for the
    /// camera's lifetime.
    unsafe fn from_raw<'a>(context: *mut c_void) -> Option<&'a Shared> {
        if context.is_null() {
            None
        } else {
            // Safety: the pointer is the live `Arc<Shared>` the
            // camera leaked for exactly this purpose.
            Some(unsafe { &*(context.cast::<Shared>()) })
        }
    }
}

/// Native objects transferred out of a poisoned camera whose
/// bounded teardown wait timed out. A detached thread owns
/// them until the session has reported `onClosed` (when there
/// was a session) and every callback has left, then frees
/// them in the same order as ordinary teardown. Pointers are
/// stored as integers so the job is `Send` without pretending
/// the NDK objects themselves are thread-safe to use: the
/// reaper only waits, then calls the close/free functions
/// exactly once. The callback boxes travel with the job so
/// they cannot be dropped while the HAL may still hold their
/// addresses. The device is deliberately absent: teardown
/// closes it before spawning the reaper, releasing the
/// cameraserver claim immediately instead of holding the
/// camera hostage for the whole reaper wait.
struct CameraReaper {
    shared: Arc<Shared>,
    had_session: bool,
    manager: usize,
    reader: usize,
    request: usize,
    output_container: usize,
    output: usize,
    output_target: usize,
    device_callbacks: Option<Box<ffi::ACameraDevice_StateCallbacks>>,
    session_callbacks: Option<Box<ffi::ACameraCaptureSession_stateCallbacks>>,
    image_listener: Option<Box<ffi::AImageReader_ImageListener>>,
}

// Safety: the job is the sole owner of the transferred NDK
// objects; no other thread touches them after teardown nulls
// the camera's pointers. `Shared` is internally synchronized.
unsafe impl Send for CameraReaper {}

impl CameraReaper {
    fn run(self) {
        let deadline = std::time::Instant::now() + REAPER_WAIT;
        let safe_to_free = loop {
            let closed = !self.had_session
                || self
                    .shared
                    .session
                    .lock()
                    .is_ok_and(|state| state.is_closed());
            if closed && self.shared.in_flight.load(Ordering::SeqCst) == 0 {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        if !safe_to_free {
            // The HAL never confirmed the close within the
            // bound. Freeing now could race a late callback or
            // an internal HAL reference, so leak the whole job
            // (bounded: once per poisoned camera instance).
            // The device was already closed by teardown, so
            // the camera itself is usable by a new instance;
            // only these inert objects and the manager remain.
            let _ = Box::leak(Box::new(self));
            return;
        }
        // Safety: each pointer is either null or a live NDK
        // object transferred exactly once from the poisoned
        // camera; `onClosed` has landed (or there was no
        // session) and no callback is in flight, and
        // `accepting` was cleared before transfer, so a late
        // callback returns without touching these objects.
        unsafe {
            if self.request != 0 {
                ffi::ACaptureRequest_free(self.request as *mut ffi::ACaptureRequest);
            }
            if self.output_target != 0 {
                ffi::ACameraOutputTarget_free(self.output_target as *mut ffi::ACameraOutputTarget);
            }
            if self.output != 0 {
                ffi::ACaptureSessionOutput_free(self.output as *mut ffi::ACaptureSessionOutput);
            }
            if self.output_container != 0 {
                ffi::ACaptureSessionOutputContainer_free(
                    self.output_container as *mut ffi::ACaptureSessionOutputContainer,
                );
            }
            if self.reader != 0 {
                ffi::AImageReader_delete(self.reader as *mut ffi::AImageReader);
            }
            if self.manager != 0 {
                ffi::ACameraManager_delete(self.manager as *mut ffi::ACameraManager);
            }
        }
        // Callback boxes drop here, after every NDK object
        // that could reference them has been freed.
        drop(self.device_callbacks);
        drop(self.session_callbacks);
        drop(self.image_listener);
    }
}

/// RAII guard for one C callback invocation: registers as
/// in-flight *before* checking `accepting`, so teardown
/// either sees this callback and waits for it, or has
/// already cleared `accepting` and this callback bails
/// without touching any camera object. The `Shared` itself
/// is leaked once callbacks are registered (see `Drop`), so
/// the atomics stay valid even for a late callback.
struct CallbackGuard<'a> {
    shared: &'a Shared,
    generation: u64,
}

impl Drop for CallbackGuard<'_> {
    fn drop(&mut self) {
        self.shared.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl CallbackGuard<'_> {
    fn is_current(&self) -> bool {
        self.shared.accepting.load(Ordering::SeqCst)
            && self.shared.generation.load(Ordering::SeqCst) == self.generation
    }
}

/// Enter a callback, or `None` when tearing down.
///
/// # Safety
/// `context` must be the `Arc::into_raw` pointer handed to
/// the callbacks (or null).
unsafe fn enter_callback<'a>(context: *mut c_void) -> Option<CallbackGuard<'a>> {
    // Safety: caller guarantees the context pointer.
    let shared = unsafe { Shared::from_raw(context) }?;
    shared.in_flight.fetch_add(1, Ordering::SeqCst);
    let guard = CallbackGuard {
        shared,
        generation: shared.generation.load(Ordering::SeqCst),
    };
    if shared.accepting.load(Ordering::SeqCst) {
        Some(guard)
    } else {
        None // guard drop unregisters
    }
}

/// Camera device disconnected (or errored): record it so the
/// next `next_frame` can report it instead of hanging.
unsafe extern "C" fn on_device_disconnected(
    context: *mut c_void,
    _device: *mut ffi::ACameraDevice,
) {
    // Safety: the context is the shared state.
    let Some(guard) = (unsafe { enter_callback(context) }) else {
        return;
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if guard.is_current()
            && let Ok(mut state) = guard.shared.session.lock()
        {
            state.note_device_error("camera disconnected".to_string());
        }
    }));
}

/// Camera device error: record the NDK error code.
unsafe extern "C" fn on_device_error(
    context: *mut c_void,
    _device: *mut ffi::ACameraDevice,
    error: c_int,
) {
    // Safety: the context is the shared state.
    let Some(guard) = (unsafe { enter_callback(context) }) else {
        return;
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if guard.is_current()
            && let Ok(mut state) = guard.shared.session.lock()
        {
            state.note_device_error(format!("camera error {error}"));
        }
    }));
}

/// Capture session started actively processing capture requests.
/// Informational only: streaming is proven by frames arriving,
/// not by this callback.
unsafe extern "C" fn on_session_active(
    context: *mut c_void,
    _session: *mut ffi::ACameraCaptureSession,
) {
    // Safety: the context is the shared state.
    let Some(guard) = (unsafe { enter_callback(context) }) else {
        return;
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if guard.is_current()
            && let Ok(mut state) = guard.shared.session.lock()
        {
            state.note_active();
        }
    }));
}

/// Capture session has no more capture requests to process.
/// Informational only, and — critically — NOT a "session is
/// configured" signal: it fires only after submitted requests
/// drain, so with a repeating request set it stays silent while
/// streaming, and before any request is submitted it may never
/// fire at all. Nothing waits on it (see `start`).
unsafe extern "C" fn on_session_ready(
    context: *mut c_void,
    _session: *mut ffi::ACameraCaptureSession,
) {
    // Safety: the context is the shared state.
    let Some(guard) = (unsafe { enter_callback(context) }) else {
        return;
    };
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if guard.is_current()
            && let Ok(mut state) = guard.shared.session.lock()
        {
            state.note_idle();
        }
    }));
}

/// Capture session closed: the session object must no longer be
/// touched, and teardown's bounded wait for this callback can
/// finish. Recorded so a close mid-stream is reported as a
/// device error instead of polling forever with no frames.
unsafe extern "C" fn on_session_closed(
    context: *mut c_void,
    _session: *mut ffi::ACameraCaptureSession,
) {
    // Safety: the context is the shared state. `onClosed`
    // deliberately bypasses the accepting/generation check:
    // teardown is waiting for exactly this callback. It only
    // touches the (leaked-once-registered) shared state.
    let Some(shared) = (unsafe { Shared::from_raw(context) }) else {
        return;
    };
    shared.in_flight.fetch_add(1, Ordering::SeqCst);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(mut state) = shared.session.lock() {
            state.note_closed();
        }
    }));
    shared.in_flight.fetch_sub(1, Ordering::SeqCst);
}

/// A frame is available in the image reader: drain the reader,
/// keep only the newest image, convert it to RGBA and send it.
/// Runs on a binder thread owned by the camera service; it must
/// never block, so a full frame channel drops the frame.
unsafe extern "C" fn on_image_available(context: *mut c_void, reader: *mut ffi::AImageReader) {
    // Safety: the context is the shared state.
    let Some(guard) = (unsafe { enter_callback(context) }) else {
        return;
    };
    if reader.is_null() {
        return;
    }
    // A panic must never unwind across the C boundary.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        on_image_available_inner(&guard, reader);
    }));
}

fn on_image_available_inner(guard: &CallbackGuard<'_>, reader: *mut ffi::AImageReader) {
    let shared = guard.shared;
    // Drain every queued image, keeping only the newest: the
    // reader holds up to 4, and stale frames are pure latency.
    let mut latest: *mut ffi::AImage = ptr::null_mut();
    // Bounded drain (reader holds at most 4): a HAL that
    // always has another image must not starve this thread.
    for _ in 0..8 {
        let mut image: *mut ffi::AImage = ptr::null_mut();
        // Safety: `reader` is the live reader that fired this
        // callback; `acquireNextImage` returns null when empty.
        let status = unsafe { ffi::AImageReader_acquireNextImage(reader, &mut image) };
        if !status_ok(status) || image.is_null() {
            break;
        }
        if !latest.is_null() {
            // Safety: `latest` came from `acquireNextImage` above.
            unsafe { ffi::AImage_delete(latest) };
        }
        latest = image;
    }
    if latest.is_null() {
        return;
    }
    if guard.is_current()
        && let Some(frame) = image_to_frame(latest)
        && let Ok(tx) = shared.frames_tx.lock()
    {
        let _ = tx.try_send(frame);
    }
    // Safety: `latest` came from `acquireNextImage` above.
    unsafe { ffi::AImage_delete(latest) };
}

/// Convert one `YUV_420_888` image to an RGBA `VideoFrame`.
/// Returns `None` when the image cannot be read (wrong plane
/// count, bad strides). The conversion itself is
/// [`crate::video::yuv420_to_rgba`] (BT.601 limited-range).
fn image_to_frame(image: *mut ffi::AImage) -> Option<VideoFrame> {
    // Safety: all reads below are from the live image pointer
    // handed to this function by the `onImageAvailable`
    // callback, which owns the image until it deletes it.
    unsafe {
        let mut width = 0i32;
        let mut height = 0i32;
        if !status_ok(ffi::AImage_getWidth(image, &mut width))
            || !status_ok(ffi::AImage_getHeight(image, &mut height))
            || width <= 0
            || height <= 0
            || width > MAX_CAMERA_DIMENSION
            || height > MAX_CAMERA_DIMENSION
            || i64::from(width) * i64::from(height) > MAX_CAMERA_PIXELS
        {
            return None;
        }
        let mut planes = 0i32;
        if !status_ok(ffi::AImage_getNumberOfPlanes(image, &mut planes)) || planes < 3 {
            return None;
        }
        let (y_data, y_len, y_stride) = plane_data(image, 0)?;
        let (u_data, u_len, u_stride) = plane_data(image, 1)?;
        let (v_data, v_len, v_stride) = plane_data(image, 2)?;
        let mut u_pixel_stride = 1i32;
        let mut v_pixel_stride = 1i32;
        let _ = ffi::AImage_getPlanePixelStride(image, 1, &mut u_pixel_stride);
        let _ = ffi::AImage_getPlanePixelStride(image, 2, &mut v_pixel_stride);
        // Strides must be plausible for the claimed size;
        // anything else is a broken HAL, not a frame.
        if y_stride < width
            || u_stride <= 0
            || v_stride <= 0
            || y_stride > width.saturating_mul(2).saturating_add(64)
            || u_stride > width.saturating_add(64)
            || v_stride > width.saturating_add(64)
            || !(1..=4).contains(&u_pixel_stride)
            || !(1..=4).contains(&v_pixel_stride)
        {
            return None;
        }
        let y_plane = std::slice::from_raw_parts(y_data, y_len);
        let u_plane = std::slice::from_raw_parts(u_data, u_len);
        let v_plane = std::slice::from_raw_parts(v_data, v_len);
        let rgba = crate::video::yuv420_to_rgba(
            crate::video::YuvPlane {
                data: y_plane,
                row_stride: usize::try_from(y_stride).unwrap_or(0),
                pixel_stride: 1,
            },
            crate::video::YuvPlane {
                data: u_plane,
                row_stride: usize::try_from(u_stride).unwrap_or(0),
                pixel_stride: usize::try_from(u_pixel_stride.max(1)).unwrap_or(1),
            },
            crate::video::YuvPlane {
                data: v_plane,
                row_stride: usize::try_from(v_stride).unwrap_or(0),
                pixel_stride: usize::try_from(v_pixel_stride.max(1)).unwrap_or(1),
            },
            usize::try_from(width).unwrap_or(0),
            usize::try_from(height).unwrap_or(0),
        )?;
        Some(VideoFrame {
            width: u32::try_from(width).unwrap_or(0),
            height: u32::try_from(height).unwrap_or(0),
            format: "RGBA".to_string(),
            data: rgba,
        })
    }
}

/// Read one plane's data pointer, length and row stride.
fn plane_data(image: *mut ffi::AImage, plane: c_int) -> Option<(*const u8, usize, c_int)> {
    // Safety: `image` is the live image from the callback.
    unsafe {
        let mut data: *mut u8 = ptr::null_mut();
        let mut len = 0i32;
        if !status_ok(ffi::AImage_getPlaneData(image, plane, &mut data, &mut len))
            || data.is_null()
            || len <= 0
        {
            return None;
        }
        let mut stride = 0i32;
        if !status_ok(ffi::AImage_getPlaneRowStride(image, plane, &mut stride)) {
            return None;
        }
        Some((data as *const u8, usize::try_from(len).unwrap_or(0), stride))
    }
}

/// Lens facing of one camera id, from its characteristics.
/// `None` when the characteristics cannot be read.
fn camera_facing(manager: *mut ffi::ACameraManager, camera_id: &CStr) -> Option<u8> {
    // Safety: `manager` is the live manager; the metadata is
    // freed before this function returns.
    unsafe {
        let mut metadata: *mut ffi::ACameraMetadata = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraCharacteristics(
            manager,
            camera_id.as_ptr(),
            &mut metadata,
        )) || metadata.is_null()
        {
            return None;
        }
        let mut entry = std::mem::zeroed::<ffi::ACameraMetadata_const_entry>();
        let facing = if status_ok(ffi::ACameraMetadata_getConstEntry(
            metadata,
            ffi::acamera_metadata_tag::ACAMERA_LENS_FACING.0,
            &mut entry,
        )) && entry.count >= 1
            && !entry.data.u8_.is_null()
        {
            // Safety: `getConstEntry` filled `entry` and its
            // `u8_` pointer points at `count` bytes.
            Some(*entry.data.u8_)
        } else {
            None
        };
        ffi::ACameraMetadata_free(metadata);
        facing
    }
}

/// Sensor orientation of one camera id, from its
/// characteristics: the clockwise angle its frames must be
/// rotated to be upright in the device's natural (portrait)
/// orientation (`ACAMERA_SENSOR_ORIENTATION`, typically 90 for
/// a back camera, 270 for a front camera). Image-reader buffers
/// arrive in sensor orientation, so without this the QR scanner
/// preview is sideways in portrait. 0 when the characteristic
/// cannot be read — the frame is then shown as delivered rather
/// than rotated by a guess.
fn camera_sensor_orientation(manager: *mut ffi::ACameraManager, camera_id: &CStr) -> i32 {
    // Safety: `manager` is the live manager; the metadata is
    // freed before this function returns.
    unsafe {
        let mut metadata: *mut ffi::ACameraMetadata = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraCharacteristics(
            manager,
            camera_id.as_ptr(),
            &mut metadata,
        )) || metadata.is_null()
        {
            return 0;
        }
        let mut entry = std::mem::zeroed::<ffi::ACameraMetadata_const_entry>();
        let orientation = if status_ok(ffi::ACameraMetadata_getConstEntry(
            metadata,
            ffi::acamera_metadata_tag::ACAMERA_SENSOR_ORIENTATION.0,
            &mut entry,
        )) && entry.count >= 1
            && !entry.data.i32_.is_null()
        {
            // Safety: `getConstEntry` filled `entry` and its
            // `i32_` pointer points at `count` values; the
            // sensor-orientation characteristic is one int32.
            normalize_sensor_orientation(*entry.data.i32_)
        } else {
            0
        };
        ffi::ACameraMetadata_free(metadata);
        orientation
    }
}

/// Supported `YUV_420_888` output sizes of one camera id, from
/// `ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS`: int32
/// quadruples of (format, width, height, input/output) where
/// the last is 0 for output. Empty when the characteristic
/// cannot be read — the caller then falls back to the
/// requested size, no worse than the old unchecked path.
fn supported_yuv_sizes(manager: *mut ffi::ACameraManager, camera_id: &CStr) -> Vec<(u32, u32)> {
    // Safety: `manager` is the live manager; the metadata is
    // freed before this function returns, and the entry data
    // is copied out before that.
    unsafe {
        let mut metadata: *mut ffi::ACameraMetadata = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraCharacteristics(
            manager,
            camera_id.as_ptr(),
            &mut metadata,
        )) || metadata.is_null()
        {
            return Vec::new();
        }
        let mut entry = std::mem::zeroed::<ffi::ACameraMetadata_const_entry>();
        let mut sizes = Vec::new();
        if status_ok(ffi::ACameraMetadata_getConstEntry(
            metadata,
            ffi::acamera_metadata_tag::ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS.0,
            &mut entry,
        )) && !entry.data.i32_.is_null()
        {
            // Cap before forming the slice: the count comes
            // from the HAL and sizes an FFI array read. Real
            // devices report at most a few hundred entries.
            let count = usize::try_from(entry.count).unwrap_or(0).min(4096);
            // Safety: `getConstEntry` filled `entry`; its
            // `i32_` pointer points at `count` int32 values
            // for this int32-typed characteristic.
            let raw = std::slice::from_raw_parts(entry.data.i32_, count);
            for quad in raw.chunks_exact(4) {
                let (format, w, h, direction) = (quad[0], quad[1], quad[2], quad[3]);
                if format
                    == i32::try_from(ffi::AIMAGE_FORMATS::AIMAGE_FORMAT_YUV_420_888.0)
                        .unwrap_or(-1)
                    && direction
                        == i32::try_from(
                            ffi::acamera_metadata_enum_acamera_scaler_available_stream_configurations::ACAMERA_SCALER_AVAILABLE_STREAM_CONFIGURATIONS_OUTPUT
                                .0,
                        )
                        .unwrap_or(-1)
                    && let (Ok(w), Ok(h)) = (u32::try_from(w), u32::try_from(h))
                    && !sizes.contains(&(w, h))
                {
                    sizes.push((w, h));
                }
            }
        }
        ffi::ACameraMetadata_free(metadata);
        sizes
    }
}

/// List camera ids in sorted order, with their lens facing.
fn list_cameras_with_facing(manager: *mut ffi::ACameraManager) -> Vec<(String, Option<u8>)> {
    // Safety: `manager` is the live manager; the id list is
    // freed before this function returns.
    unsafe {
        let mut list: *mut ffi::ACameraIdList = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraIdList(manager, &mut list)) || list.is_null() {
            return Vec::new();
        }
        let count = (*list).numCameras;
        let mut ids: Vec<(String, Option<u8>)> = Vec::new();
        if count > 0 && !(*list).cameraIds.is_null() {
            // Cap before forming the slice: the count comes
            // from the HAL and sizes an FFI array read.
            let count = usize::try_from(count).unwrap_or(0).min(MAX_CAMERAS_LISTED);
            let raw = std::slice::from_raw_parts((*list).cameraIds, count);
            for id_ptr in raw {
                if id_ptr.is_null() {
                    continue;
                }
                let id = CStr::from_ptr(*id_ptr).to_string_lossy().into_owned();
                if id.len() > 128 {
                    continue;
                }
                let c_id = CString::new(id.clone()).unwrap_or_default();
                let facing = camera_facing(manager, &c_id);
                ids.push((id, facing));
            }
        }
        ffi::ACameraManager_deleteCameraIdList(list);
        ids.sort();
        ids
    }
}

/// Names of the cameras the device reports, in selection order.
/// Empty when there are none; enumeration never fails.
#[must_use]
pub fn android_list_cameras() -> Vec<String> {
    // Safety: the manager is created and deleted in this scope.
    unsafe {
        let manager = ffi::ACameraManager_create();
        if manager.is_null() {
            return Vec::new();
        }
        let cameras = list_cameras_with_facing(manager);
        ffi::ACameraManager_delete(manager);
        cameras
            .into_iter()
            .enumerate()
            .map(|(index, (id, facing))| {
                let facing = match facing {
                    Some(f) if f == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_FRONT.0 as u8 => "front",
                    Some(f) if f == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK.0 as u8 => "back",
                    Some(_) => "external",
                    None => "unknown",
                };
                format!("{index} ({facing}): {id}")
            })
            .collect()
    }
}

/// Real camera capture via the Camera2 NDK API.
pub struct AndroidCamera {
    index: u32,
    camera_id: String,
    manager: *mut ffi::ACameraManager,
    shared: Arc<Shared>,
    /// `Arc::into_raw` pointer for the C callbacks; recovered in
    /// `Drop`. Never dereferenced from Rust except through
    /// `Shared::from_raw` inside the callbacks.
    shared_raw: *mut c_void,
    device: *mut ffi::ACameraDevice,
    session: *mut ffi::ACameraCaptureSession,
    reader: *mut ffi::AImageReader,
    request: *mut ffi::ACaptureRequest,
    output_container: *mut ffi::ACaptureSessionOutputContainer,
    output: *mut ffi::ACaptureSessionOutput,
    /// Target created from the reader's window and attached to
    /// the capture request (`ACaptureRequest_addTarget` takes a
    /// target, not the window directly).
    output_target: *mut ffi::ACameraOutputTarget,
    /// Callback structs handed to the HAL. `Option` so a
    /// timed-out teardown can transfer them to the reaper
    /// instead of dropping them under a possible late
    /// callback; `None` only on a poisoned, reaped camera.
    device_callbacks: Option<Box<ffi::ACameraDevice_StateCallbacks>>,
    session_callbacks: Option<Box<ffi::ACameraCaptureSession_stateCallbacks>>,
    image_listener: Option<Box<ffi::AImageReader_ImageListener>>,
    frames_rx: mpsc::Receiver<VideoFrame>,
    /// Callbacks have been handed to the HAL: the shared
    /// state must then be leaked, never freed, because a
    /// late callback can still arrive after teardown.
    callbacks_registered: bool,
    /// A teardown timed out with a callback still in flight;
    /// the NDK objects were transferred to the detached
    /// reaper instead of being freed under it, and this
    /// camera must not be restarted.
    poisoned: bool,
    /// The native objects and callback boxes have been
    /// transferred to the reaper; teardown is a no-op and
    /// `Drop` must not delete the manager again.
    reaped: bool,
    started: bool,
    /// When the repeating request was accepted (watchdog
    /// epoch for the first frame); `None` when not started.
    stream_started_at: Option<std::time::Instant>,
    /// When the newest frame was delivered to the caller;
    /// `None` until the first frame of this stream.
    last_frame_at: Option<std::time::Instant>,
    width: u32,
    height: u32,
    /// Clockwise rotation that makes delivered frames upright
    /// in portrait (see [`camera_sensor_orientation`]).
    sensor_orientation_degrees: i32,
}

impl std::fmt::Debug for AndroidCamera {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AndroidCamera")
            .field("index", &self.index)
            .field("camera_id", &self.camera_id)
            .field("started", &self.started)
            .field("width", &self.width)
            .field("height", &self.height)
            .field(
                "sensor_orientation_degrees",
                &self.sensor_orientation_degrees,
            )
            .finish_non_exhaustive()
    }
}

// Safety: the raw pointers are all owned by this struct and only
// ever touched from the thread that owns the camera (the call
// pipeline's capture thread); the C callbacks only touch the
// `Arc<Shared>` through `shared_raw`, never this struct. The
// NDK camera objects are thread-safe to close from the owning
// thread, which is where `stop`/`Drop` run.
unsafe impl Send for AndroidCamera {}

impl AndroidCamera {
    /// Open the camera at `index` (0 = front-facing when the
    /// device has one, else the first camera). This opens the
    /// manager and resolves the id but does not start streaming;
    /// call `start` to open the device and begin.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` when the camera
    /// manager cannot be created or no camera exists at that
    /// index.
    pub fn new(index: u32) -> Result<Self, CaptureError> {
        Self::open_selected(|cameras| {
            if index == 0 {
                Some(
                    cameras
                        .iter()
                        .find(|(_, facing)| {
                            *facing
                                == Some(
                                    ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_FRONT
                                        .0 as u8,
                                )
                        })
                        .map(|(id, _)| id.clone())
                        .unwrap_or_else(|| cameras[0].0.clone()),
                )
            } else {
                cameras
                    .get(usize::try_from(index).unwrap_or(usize::MAX))
                    .map(|(id, _)| id.clone())
            }
        })
    }

    /// Open the back-facing camera — the one a QR scanner points
    /// at another phone's screen (and the one a call does *not*
    /// want: calls use [`AndroidCamera::new`] index 0, the front
    /// camera). Falls back to the first camera when the device
    /// reports no back-facing camera. This exists because
    /// [`AndroidCamera::new`] hardwires index 0 to the front
    /// camera, so on a typical phone (id "0" = back, "1" = front)
    /// there is no index that selects the back camera at all.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` when the camera
    /// manager cannot be created or the device reports no
    /// cameras.
    pub fn new_back() -> Result<Self, CaptureError> {
        Self::open_selected(|cameras| {
            Some(
                cameras
                    .iter()
                    .find(|(_, facing)| {
                        *facing
                            == Some(
                                ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK
                                    .0 as u8,
                            )
                    })
                    .map(|(id, _)| id.clone())
                    .unwrap_or_else(|| cameras[0].0.clone()),
            )
        })
    }

    /// Create the manager, list the cameras, pick one with
    /// `select`, and build the (not yet streaming) camera for it.
    /// A `None` selection means the requested camera did not exist.
    fn open_selected(
        select: impl FnOnce(&[(String, Option<u8>)]) -> Option<String>,
    ) -> Result<Self, CaptureError> {
        // Safety: the manager is created here and deleted in
        // `Drop`; the id list is freed before returning.
        unsafe {
            let manager = ffi::ACameraManager_create();
            if manager.is_null() {
                return Err(CaptureError::Unavailable(
                    "ACameraManager_create returned null".to_string(),
                ));
            }
            let cameras = list_cameras_with_facing(manager);
            if cameras.is_empty() {
                ffi::ACameraManager_delete(manager);
                return Err(CaptureError::Unavailable(
                    "device reports no cameras".to_string(),
                ));
            }
            let Some(camera_id) = select(&cameras) else {
                ffi::ACameraManager_delete(manager);
                return Err(CaptureError::Unavailable(format!(
                    "no camera at that index (device has {})",
                    cameras.len()
                )));
            };
            let index = u32::try_from(
                cameras
                    .iter()
                    .position(|(id, _)| *id == camera_id)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            let c_id = CString::new(camera_id.clone()).unwrap_or_default();
            let sensor_orientation_degrees = camera_sensor_orientation(manager, &c_id);
            Self::open(manager, camera_id, index, sensor_orientation_degrees)
        }
    }

    /// Build the camera struct for an already-resolved camera id
    /// and a live manager (owned from here on; deleted in `Drop`).
    ///
    /// # Safety
    ///
    /// `manager` must be a live `ACameraManager` created by
    /// `ACameraManager_create`, not owned by anyone else.
    unsafe fn open(
        manager: *mut ffi::ACameraManager,
        camera_id: String,
        index: u32,
        sensor_orientation_degrees: i32,
    ) -> Result<Self, CaptureError> {
        // Safety: the caller hands over a live manager; the
        // shared state is leaked for the C callbacks exactly as
        // `new` did before this refactor, and recovered in `Drop`.
        {
            let (frames_tx, frames_rx) = mpsc::sync_channel(2);
            let shared = Arc::new(Shared {
                frames_tx: Mutex::new(frames_tx),
                accepting: AtomicBool::new(false),
                in_flight: AtomicUsize::new(0),
                generation: AtomicU64::new(0),
                session: Mutex::new(CaptureSessionState::new()),
            });
            let shared_raw = Arc::into_raw(Arc::clone(&shared))
                .cast_mut()
                .cast::<c_void>();
            Ok(Self {
                index,
                camera_id,
                manager,
                shared,
                shared_raw,
                device: ptr::null_mut(),
                session: ptr::null_mut(),
                reader: ptr::null_mut(),
                request: ptr::null_mut(),
                output_container: ptr::null_mut(),
                output: ptr::null_mut(),
                output_target: ptr::null_mut(),
                device_callbacks: Some(Box::new(ffi::ACameraDevice_StateCallbacks {
                    context: shared_raw,
                    onDisconnected: Some(on_device_disconnected),
                    onError: Some(on_device_error),
                })),
                session_callbacks: Some(Box::new(ffi::ACameraCaptureSession_stateCallbacks {
                    context: shared_raw,
                    // `onClosed` must be registered: teardown
                    // waits (bounded) for it, and a close
                    // mid-stream must be visible to `next_frame`.
                    // `onActive` is informational. `onReady` is
                    // registered for completeness but nothing
                    // waits on it — see `CaptureSessionState`.
                    onClosed: Some(on_session_closed),
                    onReady: Some(on_session_ready),
                    onActive: Some(on_session_active),
                })),
                image_listener: Some(Box::new(ffi::AImageReader_ImageListener {
                    context: shared_raw,
                    onImageAvailable: Some(on_image_available),
                })),
                frames_rx,
                stream_started_at: None,
                last_frame_at: None,
                callbacks_registered: false,
                poisoned: false,
                reaped: false,
                started: false,
                width: 0,
                height: 0,
                sensor_orientation_degrees,
            })
        }
    }

    /// The camera id this instance was opened with.
    #[must_use]
    pub fn camera_id(&self) -> &str {
        &self.camera_id
    }

    /// Why this camera can no longer produce frames, if it
    /// cannot: the device error, or a session close (see
    /// [`CaptureSessionState::failure_reason`]). `None` while the
    /// session is usable.
    fn failure_reason(&self) -> Option<String> {
        self.shared
            .session
            .lock()
            .ok()
            .and_then(|state| state.failure_reason())
    }

    /// Wait, bounded, for the session's `onClosed` callback after
    /// `ACameraCaptureSession_close`. The close completes
    /// asynchronously on the camera service's thread, and the
    /// session's outputs must not be freed — nor a new session
    /// created on the same device — while it may still reference
    /// them; likewise the `Shared` state must not be reset while
    /// a late `onClosed` could still arrive. The bound (2.5 s)
    /// keeps a device that never reports the close from stalling
    /// teardown or a retry forever; on timeout the objects go
    /// to the detached reaper instead of being freed or leaked
    /// in place.
    /// `true` only when `onClosed` actually landed and no
    /// callback is in flight. A timeout is NOT closed: the
    /// HAL may still deliver `onClosed` (or a frame/error
    /// callback) afterwards.
    fn wait_for_session_closed(&self) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2500);
        loop {
            let closed = self
                .shared
                .session
                .lock()
                .is_ok_and(|state| state.is_closed());
            if closed && self.shared.in_flight.load(Ordering::SeqCst) == 0 {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Tear down the capture session, device and reader, if any.
    /// Order matters: stop the repeating request and close the
    /// session *first* (and wait, bounded, for `onClosed`), and
    /// only then free the request / target / outputs the session
    /// referenced, close the device, and delete the reader. The
    /// old order freed the request and target while the session
    /// was still live and freed the outputs after the device was
    /// closed, which could leave the HAL holding a half-torn-down
    /// session and make the next open fail.
    #[expect(clippy::too_many_lines)]
    fn teardown(&mut self) {
        // Watchdog epochs belong to the stream being torn
        // down; a restart must not inherit a stale
        // first-frame/stall deadline.
        self.stream_started_at = None;
        self.last_frame_at = None;
        if self.reaped {
            // Objects already transferred to the reaper; a
            // second teardown (e.g. from `Drop`) must not
            // close or transfer anything again.
            self.started = false;
            return;
        }
        // Stop new callbacks touching the objects and
        // invalidate any from this session generation.
        self.shared.accepting.store(false, Ordering::SeqCst);
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
        let had_session = !self.session.is_null();
        // Safety: every pointer here is either null or a live
        // NDK object created by this struct; each is closed at
        // most once because it is nulled right after closing.
        unsafe {
            if !self.session.is_null() {
                let _ = ffi::ACameraCaptureSession_stopRepeating(self.session);
                ffi::ACameraCaptureSession_close(self.session);
                self.session = ptr::null_mut();
            }
        }
        let session_closed = !had_session || self.wait_for_session_closed();
        if !session_closed || self.shared.in_flight.load(Ordering::SeqCst) > 0 {
            // Close timed out (onClosed never landed) or a
            // callback is still executing after the bounded
            // wait: a late callback may still reference the
            // request/reader. Freeing them here would be
            // use-after-free (the camera crash on reopen), and
            // leaking them in place strands the manager and
            // reader for the process lifetime. Instead: close
            // the device now (releases the cameraserver claim
            // so a new camera instance can open immediately;
            // device close also forces session teardown, and
            // a late onClosed only touches the leaked Shared),
            // then transfer every remaining object plus the
            // callback boxes to the detached reaper, which
            // frees them once onClosed lands and no callback
            // is in flight. This instance is poisoned and
            // never restarted, so no new session can race the
            // reaper on the same Shared state.
            self.poisoned = true;
            self.reaped = true;
            // Safety: `device` is null or a live device owned
            // by this struct, closed exactly once here.
            unsafe {
                if !self.device.is_null() {
                    ffi::ACameraDevice_close(self.device);
                    self.device = ptr::null_mut();
                }
            }
            let reaper = CameraReaper {
                shared: Arc::clone(&self.shared),
                had_session,
                manager: std::mem::replace(&mut self.manager, ptr::null_mut()) as usize,
                reader: std::mem::replace(&mut self.reader, ptr::null_mut()) as usize,
                request: std::mem::replace(&mut self.request, ptr::null_mut()) as usize,
                output_container: std::mem::replace(&mut self.output_container, ptr::null_mut())
                    as usize,
                output: std::mem::replace(&mut self.output, ptr::null_mut()) as usize,
                output_target: std::mem::replace(&mut self.output_target, ptr::null_mut()) as usize,
                device_callbacks: self.device_callbacks.take(),
                session_callbacks: self.session_callbacks.take(),
                image_listener: self.image_listener.take(),
            };
            // If the thread cannot spawn, the closure (and
            // with it the reaper job) is dropped: the raw
            // objects leak inertly rather than being freed
            // under a possible callback — the safe fallback.
            let _ = std::thread::Builder::new()
                .name("aether-camera-reaper".to_string())
                .spawn(move || reaper.run());
            self.started = false;
            return;
        }
        // Safety: as above; the session is closed by now (or the
        // bounded wait expired), so nothing still references
        // these objects.
        unsafe {
            if !self.request.is_null() {
                ffi::ACaptureRequest_free(self.request);
                self.request = ptr::null_mut();
            }
            if !self.output_target.is_null() {
                ffi::ACameraOutputTarget_free(self.output_target);
                self.output_target = ptr::null_mut();
            }
            if !self.output.is_null() {
                ffi::ACaptureSessionOutput_free(self.output);
                self.output = ptr::null_mut();
            }
            if !self.output_container.is_null() {
                ffi::ACaptureSessionOutputContainer_free(self.output_container);
                self.output_container = ptr::null_mut();
            }
            if !self.device.is_null() {
                let _ = ffi::ACameraDevice_close(self.device);
                self.device = ptr::null_mut();
            }
            if !self.reader.is_null() {
                ffi::AImageReader_delete(self.reader);
                self.reader = ptr::null_mut();
            }
        }
        self.started = false;
        if let Ok(mut state) = self.shared.session.lock() {
            state.reset();
        }
    }

    /// Open the camera device, retrying once when it is still in
    /// use. A previous owner — the scan thread of a scan that was
    /// just cancelled, or a call pipeline that has not finished
    /// closing — releases the camera asynchronously, so an
    /// immediately-retried open can report `CAMERA_IN_USE` for a
    /// camera that is free a moment later. One retry after
    /// 300 ms covers that window; any other status, or a second
    /// busy status, fails at once with the NDK code instead of
    /// spinning on the UI thread.
    fn open_device(&mut self, camera_id: &CStr) -> Result<*mut ffi::ACameraDevice, CaptureError> {
        let Some(device_callbacks) = self.device_callbacks.as_deref_mut() else {
            // Callback boxes were transferred to the reaper;
            // this instance is poisoned and cannot reopen.
            return Err(CaptureError::Unavailable(
                "camera teardown timed out with a callback in flight; reopen the camera"
                    .to_string(),
            ));
        };
        // Safety: the manager, callbacks and id are live for the
        // whole call; the out-pointer is checked before use.
        unsafe {
            let mut attempts = 0;
            loop {
                let mut device: *mut ffi::ACameraDevice = ptr::null_mut();
                let status = ffi::ACameraManager_openCamera(
                    self.manager,
                    camera_id.as_ptr(),
                    &mut *device_callbacks,
                    &mut device,
                );
                if status_ok(status) && !device.is_null() {
                    return Ok(device);
                }
                let code = status.0;
                attempts += 1;
                let busy = status == ffi::camera_status_t::ACAMERA_ERROR_CAMERA_IN_USE
                    || status == ffi::camera_status_t::ACAMERA_ERROR_MAX_CAMERA_IN_USE;
                if busy && attempts < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    continue;
                }
                return Err(CaptureError::Unavailable(format!(
                    "ACameraManager_openCamera failed for {}: status {code}",
                    self.camera_id
                )));
            }
        }
    }
}

impl VideoCapture for AndroidCamera {
    fn start(&mut self, width: u32, height: u32, _fps: u32) -> Result<(), CaptureError> {
        if self.poisoned {
            return Err(CaptureError::Unavailable(
                "camera teardown timed out with a callback in flight; reopen the camera"
                    .to_string(),
            ));
        }
        if width == 0
            || height == 0
            || i32::try_from(width).unwrap_or(i32::MAX) > MAX_CAMERA_DIMENSION
            || i32::try_from(height).unwrap_or(i32::MAX) > MAX_CAMERA_DIMENSION
            || i64::try_from(u64::from(width) * u64::from(height)).unwrap_or(i64::MAX)
                > MAX_CAMERA_PIXELS
        {
            return Err(CaptureError::Unavailable(format!(
                "invalid camera size {width}x{height}"
            )));
        }
        if self.started {
            self.teardown();
            if self.poisoned {
                return Err(CaptureError::Unavailable(
                    "camera teardown timed out with a callback in flight; reopen the camera"
                        .to_string(),
                ));
            }
        }
        self.callbacks_registered = true;
        self.shared.accepting.store(true, Ordering::SeqCst);
        // Drain stale frames from a previous run.
        while self.frames_rx.try_recv().is_ok() {}
        if let Ok(mut state) = self.shared.session.lock() {
            state.reset();
        }
        // The size actually negotiated with the HAL (see
        // below); recorded on the struct after a successful
        // start so it never claims the unnegotiated request.
        let negotiated;
        // Safety: the manager, callbacks and id are live for the
        // whole call; every out-pointer is checked before use.
        unsafe {
            let camera_id = CString::new(self.camera_id.clone()).map_err(|_| {
                CaptureError::Unavailable("camera id contains a NUL byte".to_string())
            })?;
            // Negotiate against the sizes the HAL actually
            // supports for YUV output: an unsupported reader
            // size can fail session configuration outright
            // (Camera2 does not scale to arbitrary sizes).
            // No reported sizes → requested size, as before.
            let supported = supported_yuv_sizes(self.manager, &camera_id);
            negotiated =
                pick_supported_camera_size(&supported, width, height).unwrap_or((width, height));
            self.device = match self.open_device(&camera_id) {
                Ok(device) => device,
                Err(e) => {
                    self.teardown();
                    return Err(e);
                }
            };
            let mut reader: *mut ffi::AImageReader = ptr::null_mut();
            let status = ffi::AImageReader_new(
                i32::try_from(negotiated.0).unwrap_or(0),
                i32::try_from(negotiated.1).unwrap_or(0),
                ffi::AIMAGE_FORMATS::AIMAGE_FORMAT_YUV_420_888.0 as i32,
                4,
                &mut reader,
            );
            let code = status.0;
            if !status_ok(status) || reader.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_new failed: status {code}"
                )));
            }
            self.reader = reader;
            let Some(image_listener) = self.image_listener.as_deref_mut() else {
                // Transferred to the reaper by an earlier
                // timed-out teardown; never restartable.
                self.poisoned = true;
                self.teardown();
                return Err(CaptureError::Unavailable(
                    "camera teardown timed out with a callback in flight; reopen the camera"
                        .to_string(),
                ));
            };
            let status = ffi::AImageReader_setImageListener(self.reader, image_listener);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_setImageListener failed: status {code}"
                )));
            }
            let mut window: *mut ffi::ANativeWindow = ptr::null_mut();
            let status = ffi::AImageReader_getWindow(self.reader, &mut window);
            let code = status.0;
            if !status_ok(status) || window.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_getWindow failed: status {code}"
                )));
            }
            let mut container: *mut ffi::ACaptureSessionOutputContainer = ptr::null_mut();
            let status = ffi::ACaptureSessionOutputContainer_create(&mut container);
            let code = status.0;
            if !status_ok(status) || container.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutputContainer_create failed: status {code}"
                )));
            }
            self.output_container = container;
            let mut output: *mut ffi::ACaptureSessionOutput = ptr::null_mut();
            let status = ffi::ACaptureSessionOutput_create(window, &mut output);
            let code = status.0;
            if !status_ok(status) || output.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutput_create failed: status {code}"
                )));
            }
            self.output = output;
            let status =
                ffi::ACaptureSessionOutputContainer_add(self.output_container, self.output);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutputContainer_add failed: status {code}"
                )));
            }
            let Some(session_callbacks) = self.session_callbacks.as_deref() else {
                self.poisoned = true;
                self.teardown();
                return Err(CaptureError::Unavailable(
                    "camera teardown timed out with a callback in flight; reopen the camera"
                        .to_string(),
                ));
            };
            let mut session: *mut ffi::ACameraCaptureSession = ptr::null_mut();
            let status = ffi::ACameraDevice_createCaptureSession(
                self.device,
                self.output_container,
                session_callbacks,
                &mut session,
            );
            let code = status.0;
            if !status_ok(status) || session.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraDevice_createCaptureSession failed: status {code}"
                )));
            }
            self.session = session;
            // The session is configured and submittable NOW:
            // `createCaptureSession` returning `ACAMERA_OK`
            // is the configuration signal — there is no NDK
            // "configured" callback to wait for. Do NOT wait
            // for `onReady` here: it fires only after submitted
            // requests drain, so waiting for it before the first
            // request is what made every scan fail with
            // "capture session never became ready" on the
            // user's Android 16 phone. The repeating request is
            // submitted immediately, below; the first frame
            // arriving through the image reader is the real
            // proof the camera is streaming, and the scan loop
            // already polls for it with its own 60 s timeout,
            // so `start` returns as soon as the request is
            // accepted instead of blocking the UI thread.
            if let Ok(mut state) = self.shared.session.lock() {
                state.note_session_created();
            }
            // Fallback check, not a wait: if the device errored
            // or the session closed while it was being
            // configured, fail now with that reason instead of
            // returning a dead camera.
            if let Some(reason) = self.failure_reason() {
                self.teardown();
                return Err(CaptureError::Unavailable(reason));
            }
            let mut request: *mut ffi::ACaptureRequest = ptr::null_mut();
            let status = ffi::ACameraDevice_createCaptureRequest(
                self.device,
                ffi::ACameraDevice_request_template::TEMPLATE_PREVIEW,
                &mut request,
            );
            let code = status.0;
            if !status_ok(status) || request.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraDevice_createCaptureRequest failed: status {code}"
                )));
            }
            self.request = request;
            // The request takes an output *target* created from
            // the window, not the window itself.
            let mut target: *mut ffi::ACameraOutputTarget = ptr::null_mut();
            let status = ffi::ACameraOutputTarget_create(window, &mut target);
            let code = status.0;
            if !status_ok(status) || target.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraOutputTarget_create failed: status {code}"
                )));
            }
            self.output_target = target;
            let status = ffi::ACaptureRequest_addTarget(self.request, target);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureRequest_addTarget failed: status {code}"
                )));
            }
            let mut sequence_id = 0i32;
            let status = ffi::ACameraCaptureSession_setRepeatingRequest(
                self.session,
                ptr::null_mut(),
                1,
                &mut self.request,
                &mut sequence_id,
            );
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraCaptureSession_setRepeatingRequest failed: status {code}"
                )));
            }
            // Same fallback check as after session creation: a
            // device error or session close that landed while
            // the request was submitted means the camera is
            // dead despite the accepted request — fail now with
            // the real reason instead of handing the scan loop
            // a camera that will never deliver a frame.
            if let Some(reason) = self.failure_reason() {
                self.teardown();
                return Err(CaptureError::Unavailable(reason));
            }
        }
        self.width = negotiated.0;
        self.height = negotiated.1;
        // Arm the frame watchdog: the request was accepted,
        // but only a delivered frame proves streaming (see
        // `next_frame`). A HAL that never delivers — the
        // unsupported-size failure mode — is declared dead
        // in bounded time instead of polling `None` forever.
        self.stream_started_at = Some(std::time::Instant::now());
        self.last_frame_at = None;
        self.started = true;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        if !self.started {
            return Ok(None);
        }
        // A device error or a session close mid-stream ends the
        // scan with a real reason instead of polling `None`
        // until the scan loop's 60 s timeout with a frozen
        // preview.
        if let Some(reason) = self.failure_reason() {
            return Err(CaptureError::Device(reason));
        }
        // A queued frame wins over the watchdog: a caller
        // that paused polling while frames queued is not a
        // stalled camera.
        match self.frames_rx.try_recv() {
            Ok(frame) => {
                self.last_frame_at = Some(std::time::Instant::now());
                Ok(Some(frame))
            }
            Err(mpsc::TryRecvError::Empty) => {
                let since_start = self
                    .stream_started_at
                    .map_or(std::time::Duration::ZERO, |at| at.elapsed());
                let since_last_frame = self.last_frame_at.map(|at| at.elapsed());
                match camera_watchdog(since_start, since_last_frame) {
                    Some(CameraWatchdog::FirstFrameTimeout) => Err(CaptureError::Device(format!(
                        "camera produced no frames within 5s at {}x{}; the device may not support this size",
                        self.width, self.height
                    ))),
                    Some(CameraWatchdog::FrameStall) => Err(CaptureError::Device(
                        "camera stopped producing frames".to_string(),
                    )),
                    None => Ok(None),
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => Err(CaptureError::Device(
                "camera frame channel closed".to_string(),
            )),
        }
    }

    fn stop(&mut self) {
        self.teardown();
    }

    fn upright_rotation_degrees(&self) -> i32 {
        self.sensor_orientation_degrees
    }
}

impl Drop for AndroidCamera {
    fn drop(&mut self) {
        self.teardown();
        if self.callbacks_registered {
            if let Some(b) = self.device_callbacks.take() {
                let _ = Box::leak(b);
            }
            if let Some(b) = self.session_callbacks.take() {
                let _ = Box::leak(b);
            }
            if let Some(b) = self.image_listener.take() {
                let _ = Box::leak(b);
            }
        }
        // Safety: the manager was created by `new` and is closed
        // at most once (this `Drop` runs once); after a timed-out
        // teardown it is null here because ownership moved to
        // the reaper, which deletes it once the close lands.
        // The shared pointer is the `Arc::into_raw` from `new`
        // and is recovered exactly once here.
        unsafe {
            if !self.manager.is_null() {
                ffi::ACameraManager_delete(self.manager);
                self.manager = ptr::null_mut();
            }
            if !self.shared_raw.is_null() && !self.callbacks_registered {
                // Never handed to the HAL: safe to recover.
                // Once registered, a late callback may still
                // dereference it, so it is leaked deliberately
                // (one small allocation per camera instance)
                // rather than risking use-after-free.
                let _ = Arc::from_raw(self.shared_raw.cast::<Shared>());
                self.shared_raw = ptr::null_mut();
            }
        }
    }
}
