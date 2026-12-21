//! Android VP8 video codec via the NDK `MediaCodec` API
//! (`libmediandk`).
//!
//! This is the platform VP8 encoder the video round's send path
//! is built against: the pipeline's Android video sender
//! (`pipeline.rs`, `VideoTrackSender`) creates this encoder for
//! the resolved tier — resolved by `video_send::resolve_video_tier`
//! against [`platform_video_caps`](crate::video_send::platform_video_caps), which probes the device
//! through [`vp8_encoder_supported`] /
//! [`max_supported_resolution`] below — and feeds it planar YUV,
//! packetising the output as RFC 7741 packets on the video track.
//! The decoder side serves the pipeline's remote-video branch on
//! Android. There is no pure-Rust VP8 codec in this module and
//! none is invented here — the hardware codec does the work,
//! through `ndk-sys` 0.6's `AMediaCodec_*` FFI. (Desktop uses the
//! pure-Rust codec in `vp8.rs` instead; this module is the
//! Android half of the same `Vp8Encoder` name at the crate root.)
//!
//! # What `ndk-sys` 0.6 binds, and what it does not
//!
//! The vendored `ndk-sys` 0.6 source binds the whole
//! `AMediaCodec` / `AMediaFormat` core used below
//! (`AMediaCodec_createEncoderByType`,
//! `AMediaCodec_createDecoderByType`, `configure`, `start`,
//! `stop`, `flush`, `delete`, `getInputBuffer`,
//! `getOutputBuffer`, `dequeueInputBuffer`,
//! `dequeueOutputBuffer`, `queueInputBuffer`,
//! `getInputFormat`, `getOutputFormat`, `releaseOutputBuffer`,
//! `setParameters`). It binds **no** `AMediaCodecList` /
//! `AMediaCodecInfo` / `AMediaCodecStore` functions at all
//! (verified by grepping the vendored source), so the
//! capability queries below do not use
//! `AMediaCodecInfo::getCapabilitiesForType`: instead they probe
//! the device with the bound API itself —
//! [`vp8_encoder_supported`] tries to create a VP8 encoder, and
//! [`max_supported_resolution`] tries to configure one at each
//! candidate size, largest first. A probe is the authoritative
//! answer (a codec can advertise a range it then refuses to
//! configure), and it needs no unverified FFI: declaring the
//! list/info functions from memory, with the wrong signature or
//! struct layout, would corrupt memory on the phone, while a
//! failed probe only returns `false` / `(0, 0)`.
//!
//! One link note, same trap as `android_camera.rs`: `ndk-sys`
//! only links `libmediandk` under its `media` feature, which
//! this crate does not enable (the `ndk` dependency enables
//! `audio` only), so this module links `libmediandk` explicitly
//! (see the `#[link]` block below); without it the build
//! succeeds and the phone refuses to load the library.
//!
//! # Encoder input colour format
//!
//! The encoder is configured with a candidate colour format,
//! tried in order — flexible (`0x7F420888`), semi-planar
//! (`COLOR_FormatYUV420SemiPlanar`, NV12), planar
//! (`COLOR_FormatYUV420Planar`, I420) — and the format the
//! encoder actually chose is read back from
//! `AMediaCodec_getInputFormat` after `start`. A Codec2 encoder
//! may report flexible itself as the chosen format; the buffers
//! it takes are NV12, so flexible is read as semi-planar (see
//! `create_configured_encoder`) instead of failing encoder
//! creation. The caller hands
//! in planar YUV (`encode_yuv420_planar`); this module converts
//! to the chosen format (a copy for planar, a UV interleave for
//! semi-planar). Camera frames arrive as RGBA (see
//! `android_camera.rs`, which converts `YUV_420_888` to RGBA for
//! the preview); the pipeline converts RGBA back to planar YUV
//! with [`crate::video::rgba_to_i420`] (BT.601 limited range,
//! the inverse of [`crate::video::yuv420_to_rgba`]). That round
//! trip costs a little quality; plumbing native YUV planes out
//! of the camera callback would remove it, but it would also
//! rework the shared capture path the QR scanner depends on, so
//! it is a later optimisation, not a correctness requirement.
//!
//! # Decoder
//!
//! The decoder is configured lazily, on the first keyframe: the
//! remote size is not known until a frame arrives, so the VP8
//! keyframe header is parsed in pure Rust
//! ([`parse_vp8_keyframe_dimensions`], RFC 6386 §9.1) and the
//! decoder is configured with those dimensions. Non-keyframes
//! arriving before any keyframe are dropped (`Ok(None)`), never
//! guessed at. Output is YUV (planar or semi-planar, per the
//! output format's `color-format`, honouring `stride` /
//! `slice-height`) converted to RGBA with
//! [`yuv_buffer_to_rgba`]. Codec2 decoders report
//! `COLOR_FormatYUV420Flexible` as their output format and emit
//! NV12 buffers for it, and Qualcomm decoders report their 32m
//! NV12 variant — both are accepted as semi-planar there; a
//! format that is genuinely unknown is counted (see
//! [`Vp8Decoder::take_dropped_outputs`]) instead of silently
//! vanishing. When a keyframe arrives at a different size than
//! the decoder was configured for (screen share starting or
//! stopping, camera renegotiating), the decoder is rebuilt for
//! the new size instead of failing every frame after the switch.
//!
//! # Threading and backpressure
//!
//! One encoder lives on the pipeline's video thread only; one
//! decoder lives on the pipeline's remote-media task. Both are
//! `Send` (raw pointers, owned by the struct, freed in `Drop`)
//! on the same terms as `AndroidCamera`.
//! `encode_yuv420_planar` never blocks: an input buffer that is
//! not available within 10 ms returns an empty `Vec`, and the
//! pipeline counts that frame as dropped instead of queueing
//! it. [`Vp8Encoder::flush`] only drains already-produced
//! output; it does not end the stream, so the encoder stays
//! usable afterwards.
//!
//! # Host builds
//!
//! Everything that touches `AMediaCodec` is
//! `#[cfg(target_os = "android")]`. On any other platform the
//! codec types still exist (so `video_send` and the pipeline
//! compile unchanged) but constructing one returns
//! [`Vp8Error::Unsupported`] with a human-readable message, and
//! [`vp8_encoder_supported`] is `false` /
//! [`max_supported_resolution`] is `(0, 0)`. The pure helpers
//! ([`parse_vp8_keyframe_dimensions`],
//! [`yuv_buffer_to_rgba`], [`Vp8FrameAssembler`]) are
//! platform-independent and unit-tested on host.

#[cfg(target_os = "android")]
use std::ptr;

// The `ndk-sys` import is Android-only: the crate is an
// Android-only dependency (see `Cargo.toml`), so a host build
// must not name it.
#[cfg(target_os = "android")]
use ndk_sys as ffi;

/// VP8 MIME type, for `AMediaCodec_create*ByType` and the
/// encoder format.
pub const VP8_MIME: &str = "video/x-vnd.on2.vp8";

/// RTP payload type the peer connection negotiates for VP8
/// (`register_implemented_codecs` (slice7), verified by the offer-SDP test in
/// `webrtc.rs`). Mirrors `vp8::VP8_PAYLOAD_TYPE` (desktop-only
/// module); the two must stay equal.
pub const VP8_PAYLOAD_TYPE: u8 = 96;
/// RTP clock rate for video. Mirrors `vp8::VP8_CLOCK_RATE`.
pub const VP8_CLOCK_RATE: u32 = 90_000;
/// RTP payload budget per packet (descriptor + VP8 bytes).
/// Mirrors `vp8::VP8_RTP_MTU`.
pub const VP8_RTP_MTU: usize = 1200;
/// Largest complete VP8 frame accepted / assembled (mirrors
/// `vp8::MAX_VP8_FRAME_BYTES`).
pub const MAX_VP8_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Largest frame area (4K) either direction will process.
const MAX_VP8_PIXELS: u64 = 3840 * 2160;
const MAX_VP8_DIMENSION: u32 = 7680;

fn vp8_dimensions_ok(width: u32, height: u32) -> bool {
    width != 0
        && height != 0
        && width <= MAX_VP8_DIMENSION
        && height <= MAX_VP8_DIMENSION
        && u64::from(width) * u64::from(height) <= MAX_VP8_PIXELS
}

/// `MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Planar`
/// (I420): three separate planes, Y then U then V.
pub const COLOR_FORMAT_YUV420_PLANAR: i32 = 19;
/// `MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420SemiPlanar`
/// (NV12): Y plane, then one interleaved UV plane.
pub const COLOR_FORMAT_YUV420_SEMI_PLANAR: i32 = 21;
/// `MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible`:
/// the encoder picks a YUV420 layout and reports it through
/// `AMediaCodec_getInputFormat` after `start`.
pub const COLOR_FORMAT_YUV420_FLEXIBLE: i32 = 0x7F42_0888;
/// `OMX_QCOM_COLOR_FormatYUV420SemiPlanar32m`: Qualcomm's
/// NV12 variant, Y plane then one interleaved UV plane, with
/// the row stride (and slice height) aligned to 32. The layout
/// is NV12; only the alignment differs, and
/// [`yuv_buffer_to_rgba`] already honours stride / slice-height.
pub const COLOR_FORMAT_QCOM_YUV420_SEMI_PLANAR_32M: i32 = 0x7FA3_0C00;

// `ndk-sys` 0.6 declares the `AMediaCodec_*` FFI functions but
// only links `libmediandk` under its `media` feature, which this
// crate does not enable — same trap as `android_camera.rs`
// (see that module's comment): link it explicitly here so
// `libaether.so` carries `DT_NEEDED libmediandk.so`.
#[cfg(target_os = "android")]
#[link(name = "mediandk")]
unsafe extern "C" {}

/// Errors from the VP8 codec. Every message is human-readable:
/// it is surfaced to the user as the reason video is not sending.
#[derive(Debug, thiserror::Error)]
pub enum Vp8Error {
    /// This build / device has no VP8 encoder or decoder.
    #[error("VP8 codec is not available on this device: {0}")]
    Unsupported(String),
    /// Encoding failed.
    #[error("VP8 encode failed: {0}")]
    Encode(String),
    /// Decoding failed.
    #[error("VP8 decode failed: {0}")]
    Decode(String),
    /// The input was not a usable frame (wrong size, short plane).
    #[error("invalid VP8 input: {0}")]
    InvalidInput(String),
}

/// One encoded VP8 frame.
#[derive(Clone, Debug)]
pub struct EncodedFrame {
    /// VP8 bitstream bytes for this frame.
    pub data: Vec<u8>,
    /// Whether this is a keyframe (a receiver can start from it).
    pub is_keyframe: bool,
    /// Presentation timestamp in microseconds, as supplied to the
    /// encoder.
    pub pts_us: i64,
}

/// One decoded VP8 frame, as RGBA8888.
#[derive(Clone, Debug)]
pub struct DecodedFrame {
    /// RGBA8888 bytes, `width * height * 4` long.
    pub rgba: Vec<u8>,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
}

/// Parse the dimensions out of a VP8 keyframe header (RFC 6386
/// §9.1): byte 0 bit 0 is the frame type (0 = keyframe), bytes
/// 3..=5 are the `0x9d 0x01 0x2a` start code, and bytes 6..=9
/// carry width and height as 14-bit little-endian values (the
/// top two bits are a scale flag, masked off here).
/// Returns `None` for interframes, truncated data, a bad start
/// code, or zero dimensions — the decoder treats that as "not a
/// keyframe yet", never as a size to configure with.
#[must_use]
pub fn parse_vp8_keyframe_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 10 {
        return None;
    }
    if data[0] & 0x01 != 0 {
        return None;
    }
    if data[3] != 0x9d || data[4] != 0x01 || data[5] != 0x2a {
        return None;
    }
    let width = (u32::from(data[6]) | (u32::from(data[7]) << 8)) & 0x3fff;
    let height = (u32::from(data[8]) | (u32::from(data[9]) << 8)) & 0x3fff;
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height))
}

/// Convert one decoder output buffer from YUV 4:2:0 to RGBA8888
/// (BT.601 limited range, via [`crate::video::yuv420_to_rgba`]).
/// `color_format` is the output format's `color-format`: planar
/// 19 or semi-planar 21, and — the case that used to drop every
/// frame on modern devices — `COLOR_FormatYUV420Flexible`
/// (`0x7F420888`) and Qualcomm's `YUV420SemiPlanar32m`
/// (`0x7FA30C00`), which are both NV12 layouts (Y plane, then
/// one interleaved UV plane). Codec2 decoders (the standard
/// stack on Android 10+, including the VP8 decoders on Android
/// 16 phones) report flexible as their output format and emit
/// NV12 buffers, so treating flexible as anything else — or
/// rejecting it — means the decoder produces output the pipeline
/// can never display: every remote frame is silently skipped
/// while the counters claim video is live. The 32m variant
/// differs from plain NV12 only in stride alignment, which the
/// `stride` / `slice_height` handling below already honours.
/// `stride` / `slice_height` are the output format's row stride
/// and slice height (0 falls back to `width` / `height`).
/// Returns `None` for any other colour format, zero dimensions,
/// or a buffer too short for the planes it claims — the decoder
/// skips that frame instead of showing a half-decoded one.
#[must_use]
pub fn yuv_buffer_to_rgba(
    buffer: &[u8],
    width: u32,
    height: u32,
    color_format: i32,
    stride: u32,
    slice_height: u32,
) -> Option<Vec<u8>> {
    if !vp8_dimensions_ok(width, height) {
        return None;
    }
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let row_stride = usize::try_from(stride).ok()?.max(w);
    let slice_h = usize::try_from(slice_height).ok()?.max(h);
    let y_len = row_stride.saturating_mul(slice_h);
    let uv_stride = row_stride.div_ceil(2);
    let uv_h = slice_h.div_ceil(2);
    let uv_len = uv_stride.saturating_mul(uv_h);
    match color_format {
        COLOR_FORMAT_YUV420_PLANAR => {
            let y_plane = buffer.get(..y_len)?;
            let u_plane = buffer.get(y_len..y_len.saturating_add(uv_len))?;
            let v_plane = buffer.get(
                y_len.saturating_add(uv_len)..y_len.saturating_add(uv_len.saturating_mul(2)),
            )?;
            crate::video::yuv420_to_rgba(
                crate::video::YuvPlane {
                    data: y_plane,
                    row_stride,
                    pixel_stride: 1,
                },
                crate::video::YuvPlane {
                    data: u_plane,
                    row_stride: uv_stride,
                    pixel_stride: 1,
                },
                crate::video::YuvPlane {
                    data: v_plane,
                    row_stride: uv_stride,
                    pixel_stride: 1,
                },
                w,
                h,
            )
        }
        COLOR_FORMAT_YUV420_SEMI_PLANAR
        | COLOR_FORMAT_YUV420_FLEXIBLE
        | COLOR_FORMAT_QCOM_YUV420_SEMI_PLANAR_32M => {
            // NV12: one interleaved UV plane after Y. The U
            // plane is that buffer with pixel stride 2; the V
            // plane is the same buffer starting one byte later,
            // also with pixel stride 2. This arm also covers
            // flexible output (Codec2 decoders emit NV12 for it)
            // and Qualcomm's 32m variant (NV12 with 32-aligned
            // stride, honoured through `row_stride` /
            // `slice_height` above).
            let uv_bytes = buffer.get(y_len..y_len.saturating_add(uv_len.saturating_mul(2)))?;
            let y_plane = buffer.get(..y_len)?;
            let u_plane = uv_bytes;
            let v_plane = uv_bytes.get(1..)?;
            crate::video::yuv420_to_rgba(
                crate::video::YuvPlane {
                    data: y_plane,
                    row_stride,
                    pixel_stride: 1,
                },
                crate::video::YuvPlane {
                    data: u_plane,
                    row_stride,
                    pixel_stride: 2,
                },
                crate::video::YuvPlane {
                    data: v_plane,
                    row_stride,
                    pixel_stride: 2,
                },
                w,
                h,
            )
        }
        _ => None,
    }
}

/// Reassemble complete VP8 frames from RTP payloads.
///
/// Same contract as `vp8::Vp8FrameAssembler` (the desktop
/// module is not compiled on Android, so this is the Android
/// copy; keep the two in sync): each payload is one VP8 payload
/// descriptor plus frame bytes (what the remote-track sink
/// forwards). A frame is complete when the next frame starts
/// (S bit set), so the previous frame is returned on the
/// *following* frame's first packet — one frame of delay, and
/// the last frame before hangup is dropped. Packets before the
/// first frame start are dropped, never decoded as a partial
/// frame.
#[derive(Default)]
pub struct Vp8FrameAssembler {
    current: Vec<u8>,
    in_frame: bool,
    dropped_packets: u64,
}

impl Vp8FrameAssembler {
    /// Create an empty assembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one RTP payload. Returns a complete VP8 frame when
    /// the previous frame ends, else `None`.
    #[must_use]
    pub fn feed(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        use rtc::rtp::packetizer::Depacketizer;
        let mut packet = rtc::rtp::codec::vp8::Vp8Packet::default();
        if payload.len() > MAX_VP8_FRAME_BYTES {
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            self.current.clear();
            self.in_frame = false;
            return None;
        }
        let Ok(bytes) = packet.depacketize(&bytes::Bytes::copy_from_slice(payload)) else {
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            return None;
        };
        if packet.s == 1 {
            let completed = if self.in_frame && !self.current.is_empty() {
                Some(std::mem::take(&mut self.current))
            } else {
                None
            };
            if bytes.len() > MAX_VP8_FRAME_BYTES {
                self.dropped_packets = self.dropped_packets.saturating_add(1);
                self.in_frame = false;
                return completed;
            }
            self.current.extend_from_slice(&bytes);
            self.in_frame = true;
            completed
        } else if self.in_frame {
            if self.current.len().saturating_add(bytes.len()) > MAX_VP8_FRAME_BYTES {
                self.current.clear();
                self.in_frame = false;
                self.dropped_packets = self.dropped_packets.saturating_add(1);
                return None;
            }
            self.current.extend_from_slice(&bytes);
            None
        } else {
            // Mid-frame packet with no frame start seen yet.
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            None
        }
    }

    /// Payloads dropped as unparseable or mid-frame orphans.
    #[must_use]
    pub fn dropped_packets(&self) -> u64 {
        self.dropped_packets
    }
}

/// Whether an NDK media call succeeded (status `0`).
#[cfg(target_os = "android")]
fn status_ok(status: ffi::media_status_t) -> bool {
    status.0 == 0
}

/// One owned `AMediaCodec`: stopped and deleted in `Drop`.
#[cfg(target_os = "android")]
struct Codec {
    ptr: *mut ffi::AMediaCodec,
}

#[cfg(target_os = "android")]
impl Codec {
    /// Delete a codec pointer that was never wrapped (creation
    /// failed half-way through): stop first when it was started
    /// is the caller's job — this only deletes.
    fn delete(ptr: *mut ffi::AMediaCodec) {
        // Safety: `ptr` is either null or a live codec from
        // `AMediaCodec_create*ByType` that nobody else owns.
        unsafe {
            if !ptr.is_null() {
                let _ = ffi::AMediaCodec_delete(ptr);
            }
        }
    }
}

#[cfg(target_os = "android")]
impl Drop for Codec {
    fn drop(&mut self) {
        // Safety: the pointer is the live codec this struct owns;
        // `Drop` runs once, and the pointer is nulled right after
        // so a second drop cannot double-free.
        unsafe {
            if !self.ptr.is_null() {
                let _ = ffi::AMediaCodec_stop(self.ptr);
                let _ = ffi::AMediaCodec_delete(self.ptr);
                self.ptr = ptr::null_mut();
            }
        }
    }
}

// Safety: the raw pointer is owned by this struct and only ever
// touched from the thread that owns the codec (the pipeline's
// video thread for the encoder, the remote-media task for the
// decoder); `AMediaCodec` itself is thread-safe for the
// synchronous buffer API used here.
#[cfg(target_os = "android")]
unsafe impl Send for Codec {}

/// Read one int32 key from an `AMediaFormat`, if present.
#[cfg(target_os = "android")]
fn format_get_i32(format: *mut ffi::AMediaFormat, key: &std::ffi::CStr) -> Option<i32> {
    if format.is_null() {
        return None;
    }
    // Safety: `format` is a live format; the key is a valid
    // NUL-terminated C string.
    unsafe {
        let mut out = 0i32;
        if ffi::AMediaFormat_getInt32(format, key.as_ptr(), &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

/// Set one int32 key on an `AMediaFormat`.
#[cfg(target_os = "android")]
fn format_set_i32(format: *mut ffi::AMediaFormat, key: &std::ffi::CStr, value: i32) {
    // Safety: `format` is a live format; the key is a valid
    // NUL-terminated C string.
    unsafe {
        ffi::AMediaFormat_setInt32(format, key.as_ptr(), value);
    }
}

/// Set the `mime` string key on an `AMediaFormat`.
#[cfg(target_os = "android")]
fn format_set_mime(format: *mut ffi::AMediaFormat) {
    // Safety: `format` is a live format; both strings are valid
    // NUL-terminated C strings.
    unsafe {
        ffi::AMediaFormat_setString(format, c"mime".as_ptr(), c"video/x-vnd.on2.vp8".as_ptr());
    }
}

/// Create, configure and start a VP8 encoder for `width` x
/// `height` at `fps` and `bitrate_bps`, trying each candidate
/// input colour format until one configures and starts, and
/// returning the colour format the encoder actually chose
/// (read back from its input format). The caller owns the
/// returned codec.
#[cfg(target_os = "android")]
fn create_configured_encoder(
    width: u32,
    height: u32,
    fps: u32,
    bitrate_bps: u32,
) -> Result<(Codec, i32), Vp8Error> {
    const COLOR_FORMATS: [i32; 3] = [
        COLOR_FORMAT_YUV420_FLEXIBLE,
        COLOR_FORMAT_YUV420_SEMI_PLANAR,
        COLOR_FORMAT_YUV420_PLANAR,
    ];
    let mut last_error = String::from("no colour format was tried");
    for color_format in COLOR_FORMATS {
        // Safety: every pointer below is checked before use;
        // the codec and the format are deleted on every failure
        // path, exactly once.
        unsafe {
            let codec_ptr = ffi::AMediaCodec_createEncoderByType(c"video/x-vnd.on2.vp8".as_ptr());
            if codec_ptr.is_null() {
                last_error = "AMediaCodec_createEncoderByType returned null".to_string();
                continue;
            }
            let format = ffi::AMediaFormat_new();
            if format.is_null() {
                Codec::delete(codec_ptr);
                last_error = "AMediaFormat_new returned null".to_string();
                continue;
            }
            format_set_mime(format);
            format_set_i32(format, c"width", i32::try_from(width).unwrap_or(0));
            format_set_i32(format, c"height", i32::try_from(height).unwrap_or(0));
            format_set_i32(format, c"frame-rate", i32::try_from(fps).unwrap_or(0));
            format_set_i32(format, c"bitrate", i32::try_from(bitrate_bps).unwrap_or(0));
            // A keyframe every second bounds recovery from a lost
            // keyframe (PLI + signalling fallback, slice7): the receiver re-syncs within
            // a second instead of waiting for a 5 s interval.
            format_set_i32(format, c"i-frame-interval", 1);
            format_set_i32(format, c"color-format", color_format);
            let status = ffi::AMediaCodec_configure(
                codec_ptr,
                format,
                ptr::null_mut(),
                ptr::null_mut(),
                ffi::AMEDIACODEC_CONFIGURE_FLAG_ENCODE as u32,
            );
            ffi::AMediaFormat_delete(format);
            if !status_ok(status) {
                Codec::delete(codec_ptr);
                last_error = format!("configure failed: status {}", status.0);
                continue;
            }
            let status = ffi::AMediaCodec_start(codec_ptr);
            if !status_ok(status) {
                Codec::delete(codec_ptr);
                last_error = format!("start failed: status {}", status.0);
                continue;
            }
            // Learn the actual input colour format: a flexible
            // configuration usually resolves to a concrete one
            // here — but a Codec2 encoder may report flexible
            // itself as the chosen layout, and the buffers it
            // takes are NV12 (the same layout a flexible
            // decoder emits), so flexible is read as
            // semi-planar rather than failing encoder creation
            // outright. Rejecting it here used to mean the
            // whole video send path failed on such devices
            // while the local preview kept moving, so the user
            // believed video was being sent and the peer saw
            // nothing.
            let input_format = ffi::AMediaCodec_getInputFormat(codec_ptr);
            let actual = if input_format.is_null() {
                color_format
            } else {
                let chosen = format_get_i32(input_format, c"color-format").unwrap_or(color_format);
                ffi::AMediaFormat_delete(input_format);
                chosen
            };
            let actual = if actual == COLOR_FORMAT_YUV420_FLEXIBLE {
                COLOR_FORMAT_YUV420_SEMI_PLANAR
            } else {
                actual
            };
            if actual != COLOR_FORMAT_YUV420_PLANAR && actual != COLOR_FORMAT_YUV420_SEMI_PLANAR {
                Codec::delete(codec_ptr);
                last_error = format!("encoder chose unsupported colour format {actual}");
                continue;
            }
            return Ok((Codec { ptr: codec_ptr }, actual));
        }
    }
    Err(Vp8Error::Encode(format!(
        "no VP8 encoder configuration worked ({last_error})"
    )))
}

/// VP8 encoder (Android MediaCodec hardware encoder).
#[cfg(target_os = "android")]
pub struct Vp8Encoder {
    codec: Codec,
    /// Width the encoder was configured for.
    width: u32,
    /// Height the encoder was configured for.
    height: u32,
    /// Input colour format the encoder actually chose (planar
    /// or semi-planar; see `create_configured_encoder`).
    color_format: i32,
    /// Current target bitrate (adaptive ladder updates it via
    /// `AMediaCodec_setParameters`).
    bitrate_bps: u32,
}

#[cfg(target_os = "android")]
// Safety: as for `Codec` — the encoder is owned by one thread
// (the pipeline's video thread) for its whole lifetime.
unsafe impl Send for Vp8Encoder {}

#[cfg(target_os = "android")]
impl Vp8Encoder {
    /// Create an encoder for `width` x `height` at `fps` frames
    /// per second and `bitrate_bps` bits per second.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::InvalidInput`] for a zero dimension,
    /// an odd dimension (VP8 encoders need even sizes), or a
    /// zero frame rate / bitrate; [`Vp8Error::Unsupported`]
    /// when the device has no VP8 encoder; [`Vp8Error::Encode`]
    /// when no colour format configures.
    // `u32::is_multiple_of` needs Rust 1.87; the workspace MSRV
    // is 1.80, so the remainder check stays.
    #[expect(clippy::manual_is_multiple_of)]
    pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, Vp8Error> {
        if width == 0 || height == 0 {
            return Err(Vp8Error::InvalidInput(
                "encoder dimensions must be non-zero".to_string(),
            ));
        }
        if width % 2 != 0 || height % 2 != 0 {
            return Err(Vp8Error::InvalidInput(format!(
                "encoder dimensions must be even, got {width}x{height}"
            )));
        }
        if !vp8_dimensions_ok(width, height) {
            return Err(Vp8Error::InvalidInput(format!(
                "encoder dimensions out of range: {width}x{height}"
            )));
        }
        if fps == 0 || fps > 240 || bitrate_bps == 0 || bitrate_bps > 100_000_000 {
            return Err(Vp8Error::InvalidInput(
                "encoder frame rate / bitrate out of range".to_string(),
            ));
        }
        let (codec, color_format) = create_configured_encoder(width, height, fps, bitrate_bps)?;
        Ok(Self {
            codec,
            width,
            height,
            color_format,
            bitrate_bps,
        })
    }

    /// Encoded size.
    #[must_use]
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Force the next frame to be a keyframe (after a source
    /// change, or when the peer reports it lost one). This asks
    /// the codec for a sync frame through `AMediaCodec_setParameters`
    /// (`request-sync`); a codec that ignores the request still
    /// emits its periodic keyframe (every second, see `new`).
    pub fn request_keyframe(&mut self) {
        // Safety: the codec is live; the parameter format is
        // deleted right after the call.
        unsafe {
            let params = ffi::AMediaFormat_new();
            if params.is_null() {
                return;
            }
            format_set_i32(params, c"request-sync", 0);
            let _ = ffi::AMediaCodec_setParameters(self.codec.ptr, params);
            ffi::AMediaFormat_delete(params);
        }
    }

    /// Current target bitrate in bits per second.
    #[must_use]
    pub fn bitrate_bps(&self) -> u32 {
        self.bitrate_bps
    }

    /// Change the target bitrate live (adaptive ladder) via
    /// `AMediaCodec_setParameters` `video-bitrate` — no codec
    /// restart, no keyframe storm. A codec that ignores the
    /// parameter keeps its configured rate; the stored value
    /// is still updated so a later recreate uses the new rate.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::InvalidInput`] for a zero bitrate.
    pub fn set_bitrate_bps(&mut self, bitrate_bps: u32) -> Result<(), Vp8Error> {
        if bitrate_bps == 0 || bitrate_bps > 100_000_000 {
            return Err(Vp8Error::InvalidInput(
                "encoder bitrate out of range".to_string(),
            ));
        }
        if bitrate_bps == self.bitrate_bps {
            return Ok(());
        }
        self.bitrate_bps = bitrate_bps;
        // Safety: as in `request_keyframe` — live codec,
        // parameter format deleted right after the call.
        unsafe {
            let params = ffi::AMediaFormat_new();
            if params.is_null() {
                return Ok(());
            }
            format_set_i32(
                params,
                c"video-bitrate",
                i32::try_from(bitrate_bps).unwrap_or(i32::MAX),
            );
            let _ = ffi::AMediaCodec_setParameters(self.codec.ptr, params);
            ffi::AMediaFormat_delete(params);
        }
        Ok(())
    }

    /// Encode one I420 frame: tightly-packed Y, U and V planes
    /// for a `width` x `height` frame (the size from
    /// [`Self::new`]). Returns the frames the encoder produced
    /// — usually exactly one, empty when the encoder had no
    /// input buffer free within 10 ms (the caller drops that
    /// frame instead of queueing it).
    ///
    /// # Errors
    ///
    /// Returns an error when the planes are too short for the
    /// configured size, the input buffer is too small, or a
    /// codec call fails.
    pub fn encode_yuv420_planar(
        &mut self,
        y: &[u8],
        u: &[u8],
        v: &[u8],
        pts_us: i64,
    ) -> Result<Vec<EncodedFrame>, Vp8Error> {
        let w = usize::try_from(self.width).unwrap_or(0);
        let h = usize::try_from(self.height).unwrap_or(0);
        let uv_len = w.div_ceil(2).saturating_mul(h.div_ceil(2));
        if y.len() != w.saturating_mul(h) || u.len() != uv_len || v.len() != uv_len {
            return Err(Vp8Error::InvalidInput(format!(
                "short YUV planes: Y {} + U {} + V {} bytes for {}x{}",
                y.len(),
                u.len(),
                v.len(),
                self.width,
                self.height
            )));
        }
        let input: Vec<u8> = match self.color_format {
            COLOR_FORMAT_YUV420_PLANAR => {
                let mut packed =
                    Vec::with_capacity(y.len().saturating_add(u.len()).saturating_add(v.len()));
                packed.extend_from_slice(y);
                packed.extend_from_slice(u);
                packed.extend_from_slice(v);
                packed
            }
            COLOR_FORMAT_YUV420_SEMI_PLANAR => {
                let mut packed =
                    Vec::with_capacity(y.len().saturating_add(uv_len.saturating_mul(2)));
                packed.extend_from_slice(y);
                for index in 0..uv_len {
                    packed.push(u[index]);
                    packed.push(v[index]);
                }
                packed
            }
            other => {
                return Err(Vp8Error::Encode(format!(
                    "unsupported encoder colour format {other}"
                )));
            }
        };
        // Safety: the codec is live; the input buffer pointer
        // and size come from `AMediaCodec_getInputBuffer` and are
        // checked before the copy.
        unsafe {
            let index = ffi::AMediaCodec_dequeueInputBuffer(self.codec.ptr, 10_000);
            if index < 0 {
                // Encoder busy: no input buffer within 10 ms.
                // Returning empty (not an error) lets the
                // pipeline drop this frame and keep going.
                return Ok(Vec::new());
            }
            let index = usize::try_from(index).map_err(|_| {
                Vp8Error::Encode("encoder returned a negative input buffer index".to_string())
            })?;
            let mut buf_size = 0usize;
            let buf = ffi::AMediaCodec_getInputBuffer(self.codec.ptr, index, &mut buf_size);
            if buf.is_null() {
                return Err(Vp8Error::Encode("encoder input buffer is null".to_string()));
            }
            if buf_size < input.len() {
                return Err(Vp8Error::Encode(format!(
                    "encoder input buffer too small: {buf_size} < {}",
                    input.len()
                )));
            }
            ptr::copy_nonoverlapping(input.as_ptr(), buf, input.len());
            let status = ffi::AMediaCodec_queueInputBuffer(
                self.codec.ptr,
                index,
                0,
                input.len(),
                u64::try_from(pts_us.max(0)).unwrap_or(0),
                0,
            );
            if !status_ok(status) {
                return Err(Vp8Error::Encode(format!(
                    "queueInputBuffer failed: status {}",
                    status.0
                )));
            }
        }
        self.drain_outputs()
    }

    /// Drain already-produced output without ending the stream.
    /// Returns the encoded frames, if any.
    ///
    /// # Errors
    ///
    /// Returns an error when an output buffer cannot be read.
    pub fn flush(&mut self) -> Result<Vec<EncodedFrame>, Vp8Error> {
        self.drain_outputs()
    }

    /// Dequeue every available output buffer (0 µs timeout) and
    /// collect the frames, skipping codec-config buffers.
    fn drain_outputs(&mut self) -> Result<Vec<EncodedFrame>, Vp8Error> {
        let mut frames = Vec::new();
        // Bounded: a codec endlessly reporting format changes
        // or output must not spin / grow `frames` forever.
        for _ in 0..64 {
            let mut info = ffi::AMediaCodecBufferInfo {
                offset: 0,
                size: 0,
                presentationTimeUs: 0,
                flags: 0,
            };
            // Safety: the codec is live; `info` is a valid
            // out-pointer; output buffers are released exactly
            // once, below.
            let index =
                unsafe { ffi::AMediaCodec_dequeueOutputBuffer(self.codec.ptr, &mut info, 0) };
            if index == ffi::AMEDIACODEC_INFO_TRY_AGAIN_LATER as isize {
                break;
            }
            if index == ffi::AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED as isize {
                // The encoder changed its output format: refresh
                // the recorded input colour format in case the
                // input layout changed with it.
                unsafe {
                    let format = ffi::AMediaCodec_getOutputFormat(self.codec.ptr);
                    if !format.is_null() {
                        if let Some(chosen) = format_get_i32(format, c"color-format") {
                            self.color_format = chosen;
                        }
                        ffi::AMediaFormat_delete(format);
                    }
                }
                continue;
            }
            if index == ffi::AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED as isize {
                continue;
            }
            if index < 0 {
                break;
            }
            let index = usize::try_from(index).map_err(|_| {
                Vp8Error::Encode("encoder returned a negative output buffer index".to_string())
            })?;
            unsafe {
                let mut buf_size = 0usize;
                let buf = ffi::AMediaCodec_getOutputBuffer(self.codec.ptr, index, &mut buf_size);
                if !buf.is_null() && info.size > 0 {
                    let offset = usize::try_from(info.offset).unwrap_or(0);
                    let size = usize::try_from(info.size).unwrap_or(0);
                    if offset.saturating_add(size) <= buf_size {
                        let data = std::slice::from_raw_parts(buf.add(offset), size).to_vec();
                        let is_keyframe = info.flags & ffi::AMEDIACODEC_BUFFER_FLAG_KEY_FRAME != 0;
                        let is_config = info.flags & ffi::AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG != 0;
                        if !is_config {
                            frames.push(EncodedFrame {
                                data,
                                is_keyframe,
                                pts_us: info.presentationTimeUs,
                            });
                        }
                    }
                }
                let _ = ffi::AMediaCodec_releaseOutputBuffer(self.codec.ptr, index, false);
            }
        }
        Ok(frames)
    }
}

/// VP8 decoder (Android MediaCodec hardware decoder).
#[cfg(target_os = "android")]
pub struct Vp8Decoder {
    codec: Codec,
    /// Width the decoder was configured for (0 until the first
    /// keyframe configures it).
    width: u32,
    /// Height the decoder was configured for.
    height: u32,
    /// Whether `configure` has run yet.
    configured: bool,
    /// Output buffers the decoder produced but
    /// [`yuv_buffer_to_rgba`] could not convert (unknown colour
    /// format, short buffer): frames that arrived and were lost
    /// at the last step. Read (and reset) with
    /// [`Self::take_dropped_outputs`], so the pipeline can count
    /// them as errors instead of silently showing nothing while
    /// the "decoded" counter climbs.
    dropped_outputs: u64,
    /// When the decoder was last (re)configured. A peer
    /// alternating keyframe sizes must not force a codec
    /// create/configure/start per frame.
    last_configure: Option<std::time::Instant>,
}

#[cfg(target_os = "android")]
// Safety: as for `Codec` — the decoder is owned by one task
// (the pipeline's remote-media task) for its whole lifetime.
unsafe impl Send for Vp8Decoder {}

#[cfg(target_os = "android")]
impl Vp8Decoder {
    /// Create a decoder. It is configured lazily, on the first
    /// keyframe ([`Self::decode`] parses the dimensions out of
    /// the VP8 header), because the remote size is not known
    /// before the first frame arrives.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::Unsupported`] when the device has no
    /// VP8 decoder.
    pub fn new() -> Result<Self, Vp8Error> {
        Ok(Self {
            codec: Self::create_codec()?,
            width: 0,
            height: 0,
            configured: false,
            dropped_outputs: 0,
            last_configure: None,
        })
    }

    /// Create one unconfigured VP8 decoder codec.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::Unsupported`] when the device has no
    /// VP8 decoder.
    fn create_codec() -> Result<Codec, Vp8Error> {
        // Safety: the pointer is checked before wrapping.
        unsafe {
            let ptr = ffi::AMediaCodec_createDecoderByType(c"video/x-vnd.on2.vp8".as_ptr());
            if ptr.is_null() {
                return Err(Vp8Error::Unsupported(
                    "this device has no VP8 decoder (AMediaCodec_createDecoderByType returned null)"
                        .to_string(),
                ));
            }
            Ok(Codec { ptr })
        }
    }

    /// Whether the decoder has been configured yet — i.e.
    /// whether it has seen a keyframe. The pipeline uses this
    /// to tell "an interframe arrived before any keyframe" apart
    /// from "a configured decoder has not produced output yet".
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.configured
    }

    /// Output buffers produced since the last call that
    /// [`yuv_buffer_to_rgba`] could not convert, and reset the
    /// count to zero: decoded frames that arrived and were lost
    /// at the last step. The pipeline adds these to its remote
    /// video error counter, so a decoder whose output format
    /// this build cannot read shows up as an error instead of a
    /// black remote video with a "live" status.
    #[must_use]
    pub fn take_dropped_outputs(&mut self) -> u64 {
        std::mem::take(&mut self.dropped_outputs)
    }

    /// Decode one complete VP8 frame. Returns the decoded RGBA
    /// frame, or `None` when the frame needs more data to
    /// produce one (an interframe before any keyframe, or no
    /// output buffer ready yet). A keyframe at a different size
    /// than the decoder was configured for rebuilds the decoder
    /// for the new size first: a `MediaCodec` decoder configured
    /// for the camera size cannot decode screen-share frames at
    /// the screen size, so without the rebuild every frame after
    /// a source switch fails and remote video stays black until
    /// the size happens to switch back.
    ///
    /// # Errors
    ///
    /// Returns an error for empty input, a frame larger than
    /// the decoder's input buffer, or a codec failure.
    pub fn decode(&mut self, data: &[u8]) -> Result<Option<DecodedFrame>, Vp8Error> {
        if data.is_empty() {
            return Err(Vp8Error::InvalidInput(
                "cannot decode an empty VP8 frame".to_string(),
            ));
        }
        if data.len() > MAX_VP8_FRAME_BYTES {
            return Err(Vp8Error::InvalidInput(format!(
                "VP8 frame too large: {} bytes",
                data.len()
            )));
        }
        if let Some((width, height)) = parse_vp8_keyframe_dimensions(data)
            && !vp8_dimensions_ok(width, height)
        {
            return Err(Vp8Error::InvalidInput(format!(
                "VP8 dimensions out of range: {width}x{height}"
            )));
        }
        if !self.configured {
            let Some((width, height)) = parse_vp8_keyframe_dimensions(data) else {
                // Waiting for a keyframe: drop the interframe,
                // never guess a size.
                return Ok(None);
            };
            self.configure(width, height)?;
        } else if let Some((width, height)) = parse_vp8_keyframe_dimensions(data) {
            // A keyframe is the only frame that carries a size,
            // and the sender forces one on every source switch:
            // a new size here means the peer switched source
            // (camera <-> screen) or renegotiated, and the
            // decoder must follow it. Interframes never reach
            // this branch (the parser returns `None` for them),
            // so a configured decoder keeps decoding them at
            // the size it has.
            if (width, height) != (self.width, self.height) {
                // Rate-limit rebuilds: alternating keyframe
                // sizes are a codec-churn DoS. Drop this frame;
                // the next keyframe (<=1 s later from a real
                // sender) reconfigures.
                if self
                    .last_configure
                    .is_some_and(|at| at.elapsed() < std::time::Duration::from_millis(500))
                {
                    return Ok(None);
                }
                self.configure(width, height)?;
            }
        }
        // Safety: the codec is live; the input buffer pointer
        // and size come from `AMediaCodec_getInputBuffer` and are
        // checked before the copy.
        unsafe {
            let index = ffi::AMediaCodec_dequeueInputBuffer(self.codec.ptr, 10_000);
            if index < 0 {
                return Ok(None);
            }
            let index = usize::try_from(index).map_err(|_| {
                Vp8Error::Decode("decoder returned a negative input buffer index".to_string())
            })?;
            let mut buf_size = 0usize;
            let buf = ffi::AMediaCodec_getInputBuffer(self.codec.ptr, index, &mut buf_size);
            if buf.is_null() {
                return Err(Vp8Error::Decode("decoder input buffer is null".to_string()));
            }
            if buf_size < data.len() {
                return Err(Vp8Error::Decode(format!(
                    "VP8 frame ({} bytes) is larger than the decoder input buffer ({buf_size} bytes)",
                    data.len()
                )));
            }
            ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
            let pts_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_micros()).unwrap_or(0))
                .unwrap_or(0);
            let status = ffi::AMediaCodec_queueInputBuffer(
                self.codec.ptr,
                index,
                0,
                data.len(),
                u64::try_from(pts_us.max(0)).unwrap_or(0),
                0,
            );
            if !status_ok(status) {
                return Err(Vp8Error::Decode(format!(
                    "queueInputBuffer failed: status {}",
                    status.0
                )));
            }
        }
        self.drain_outputs()
    }

    /// Configure (and start) the decoder for `width` x
    /// `height`. Runs on the first keyframe, and again whenever
    /// a keyframe arrives at a different size: a fresh codec is
    /// created and configured first, and only then replaces the
    /// old one (whose `Drop` stops and deletes it), so a failed
    /// reconfigure leaves the working decoder in place instead
    /// of destroying it.
    fn configure(&mut self, width: u32, height: u32) -> Result<(), Vp8Error> {
        let codec = Self::create_codec()?;
        // Safety: the codec is live; the format is deleted on
        // every path.
        unsafe {
            let format = ffi::AMediaFormat_new();
            if format.is_null() {
                return Err(Vp8Error::Decode(
                    "AMediaFormat_new returned null".to_string(),
                ));
            }
            format_set_mime(format);
            format_set_i32(format, c"width", i32::try_from(width).unwrap_or(0));
            format_set_i32(format, c"height", i32::try_from(height).unwrap_or(0));
            let status =
                ffi::AMediaCodec_configure(codec.ptr, format, ptr::null_mut(), ptr::null_mut(), 0);
            ffi::AMediaFormat_delete(format);
            if !status_ok(status) {
                return Err(Vp8Error::Decode(format!(
                    "decoder configure failed for {width}x{height}: status {}",
                    status.0
                )));
            }
            let status = ffi::AMediaCodec_start(codec.ptr);
            if !status_ok(status) {
                return Err(Vp8Error::Decode(format!(
                    "decoder start failed: status {}",
                    status.0
                )));
            }
        }
        self.codec = codec;
        self.width = width;
        self.height = height;
        self.configured = true;
        self.last_configure = Some(std::time::Instant::now());
        Ok(())
    }

    /// Dequeue every available output buffer and convert the
    /// latest one to RGBA; earlier outputs in the same drain
    /// are superseded (newest wins — the call screen shows the
    /// latest frame, never a queue of stale ones).
    fn drain_outputs(&mut self) -> Result<Option<DecodedFrame>, Vp8Error> {
        let mut latest: Option<DecodedFrame> = None;
        for _ in 0..64 {
            let mut info = ffi::AMediaCodecBufferInfo {
                offset: 0,
                size: 0,
                presentationTimeUs: 0,
                flags: 0,
            };
            // Safety: the codec is live; `info` is a valid
            // out-pointer; output buffers are released exactly
            // once, below; the output format (when read) is
            // deleted after reading.
            let index =
                unsafe { ffi::AMediaCodec_dequeueOutputBuffer(self.codec.ptr, &mut info, 0) };
            if index == ffi::AMEDIACODEC_INFO_TRY_AGAIN_LATER as isize {
                break;
            }
            if index == ffi::AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED as isize
                || index == ffi::AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED as isize
            {
                continue;
            }
            if index < 0 {
                break;
            }
            let index = usize::try_from(index).map_err(|_| {
                Vp8Error::Decode("decoder returned a negative output buffer index".to_string())
            })?;
            unsafe {
                let mut buf_size = 0usize;
                let buf = ffi::AMediaCodec_getOutputBuffer(self.codec.ptr, index, &mut buf_size);
                let output_format = ffi::AMediaCodec_getOutputFormat(self.codec.ptr);
                let (width, height, color_format, stride, slice_height) = if output_format.is_null()
                {
                    (
                        self.width,
                        self.height,
                        COLOR_FORMAT_YUV420_PLANAR,
                        self.width,
                        self.height,
                    )
                } else {
                    let w = format_get_i32(output_format, c"width")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(self.width);
                    let h = format_get_i32(output_format, c"height")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(self.height);
                    let cf = format_get_i32(output_format, c"color-format")
                        .unwrap_or(COLOR_FORMAT_YUV420_PLANAR);
                    let stride = format_get_i32(output_format, c"stride")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(w);
                    let slice_height = format_get_i32(output_format, c"slice-height")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(h);
                    ffi::AMediaFormat_delete(output_format);
                    (w, h, cf, stride, slice_height)
                };
                if !buf.is_null() && info.size > 0 && width > 0 && height > 0 {
                    let offset = usize::try_from(info.offset).unwrap_or(0);
                    let size = usize::try_from(info.size).unwrap_or(0);
                    if offset.saturating_add(size) <= buf_size {
                        let bytes = std::slice::from_raw_parts(buf.add(offset), size);
                        match yuv_buffer_to_rgba(
                            bytes,
                            width,
                            height,
                            color_format,
                            stride,
                            slice_height,
                        ) {
                            Some(rgba) => {
                                latest = Some(DecodedFrame {
                                    rgba,
                                    width,
                                    height,
                                });
                            }
                            // The decoder produced a frame this
                            // build cannot convert (an output
                            // colour format outside the NV12 /
                            // I420 set): count it, so the
                            // pipeline reports it as an error
                            // instead of silently showing
                            // nothing while the "decoded"
                            // counter climbs.
                            None => {
                                self.dropped_outputs = self.dropped_outputs.saturating_add(1);
                            }
                        }
                    }
                }
                let _ = ffi::AMediaCodec_releaseOutputBuffer(self.codec.ptr, index, false);
            }
        }
        Ok(latest)
    }
}

/// Whether this device can VP8-encode call video: a VP8
/// encoder can be created. Never panics; a missing codec is
/// `false`, never a crash.
#[cfg(target_os = "android")]
#[must_use]
pub fn vp8_encoder_supported() -> bool {
    // Safety: the pointer is checked, then deleted exactly once.
    unsafe {
        let ptr = ffi::AMediaCodec_createEncoderByType(c"video/x-vnd.on2.vp8".as_ptr());
        if ptr.is_null() {
            return false;
        }
        Codec::delete(ptr);
        true
    }
}

/// The largest resolution this device can VP8-encode, as
/// `(width, height)`: the largest candidate size a VP8 encoder
/// configures for (3840x2160, 1920x1080, 1280x720, 640x480, in
/// that order). `(0, 0)` when no size configures. Each probe
/// creates, configures and deletes a codec, so call this once
/// per call setup, not per frame.
#[cfg(target_os = "android")]
#[must_use]
pub fn max_supported_resolution() -> (u32, u32) {
    const CANDIDATES: [(u32, u32); 4] = [(3840, 2160), (1920, 1080), (1280, 720), (640, 480)];
    for (width, height) in CANDIDATES {
        if let Ok((codec, _)) = create_configured_encoder(width, height, 30, 2_000_000) {
            drop(codec);
            return (width, height);
        }
    }
    (0, 0)
}

/// VP8 encoder — host stub: no `MediaCodec` here, so construction
/// always fails honestly (see the module docs). The pipeline
/// treats that as "preview-only" and says so on the call screen.
#[cfg(not(target_os = "android"))]
pub struct Vp8Encoder {
    /// Width the encoder was configured for.
    width: u32,
    /// Height the encoder was configured for.
    height: u32,
}

#[cfg(not(target_os = "android"))]
impl Vp8Encoder {
    /// Create an encoder for `width` x `height` at `fps` frames
    /// per second and `bitrate_bps` bits per second.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::Unsupported`] on this platform, or
    /// [`Vp8Error::InvalidInput`] for a zero dimension / frame
    /// rate / bitrate.
    // `u32::is_multiple_of` needs Rust 1.87; the workspace MSRV
    // is 1.80, so the remainder check stays.
    #[expect(clippy::manual_is_multiple_of)]
    pub fn new(width: u32, height: u32, fps: u32, bitrate_bps: u32) -> Result<Self, Vp8Error> {
        if width == 0 || height == 0 {
            return Err(Vp8Error::InvalidInput(
                "encoder dimensions must be non-zero".to_string(),
            ));
        }
        if width % 2 != 0 || height % 2 != 0 {
            return Err(Vp8Error::InvalidInput(format!(
                "encoder dimensions must be even, got {width}x{height}"
            )));
        }
        if !vp8_dimensions_ok(width, height) {
            return Err(Vp8Error::InvalidInput(format!(
                "encoder dimensions out of range: {width}x{height}"
            )));
        }
        if fps == 0 || fps > 240 || bitrate_bps == 0 || bitrate_bps > 100_000_000 {
            return Err(Vp8Error::InvalidInput(
                "encoder frame rate / bitrate out of range".to_string(),
            ));
        }
        // Stub: the MediaCodec body is Android-only. The error
        // names the gap instead of returning a fake encoder that
        // would drop every frame silently.
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 encoder is not available on this platform — video is preview-only until it runs on Android"
                .to_string(),
        ))
    }

    /// Encoded size.
    #[must_use]
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Force the next frame to be a keyframe. Host stub: there
    /// is no encoder to ask.
    pub fn request_keyframe(&mut self) {}

    /// Current target bitrate. Host stub: no encoder exists.
    #[must_use]
    pub fn bitrate_bps(&self) -> u32 {
        0
    }

    /// Change the target bitrate. Host stub: honestly
    /// unsupported, like every other encoder operation here.
    ///
    /// # Errors
    ///
    /// Always returns [`Vp8Error::Unsupported`] on this platform.
    pub fn set_bitrate_bps(&mut self, _bitrate_bps: u32) -> Result<(), Vp8Error> {
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 encoder is not available on this platform".to_string(),
        ))
    }

    /// Encode one I420 frame: tightly-packed Y, U and V planes
    /// for a `width` x `height` frame (the size from
    /// [`Self::new`]).
    ///
    /// # Errors
    ///
    /// Returns an error when the codec is unavailable or the
    /// planes are too short for the configured size.
    pub fn encode_yuv420_planar(
        &mut self,
        _y: &[u8],
        _u: &[u8],
        _v: &[u8],
        _pts_us: i64,
    ) -> Result<Vec<EncodedFrame>, Vp8Error> {
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 encoder is not available on this platform".to_string(),
        ))
    }

    /// Drain already-produced output. Host stub: there is no
    /// encoder to drain.
    ///
    /// # Errors
    ///
    /// Always returns [`Vp8Error::Unsupported`] on this platform.
    pub fn flush(&mut self) -> Result<Vec<EncodedFrame>, Vp8Error> {
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 encoder is not available on this platform".to_string(),
        ))
    }
}

/// VP8 decoder — host stub: no `MediaCodec` here, so construction
/// always fails honestly (see the module docs).
#[cfg(not(target_os = "android"))]
pub struct Vp8Decoder;

#[cfg(not(target_os = "android"))]
impl Vp8Decoder {
    /// Create a decoder.
    ///
    /// # Errors
    ///
    /// Returns [`Vp8Error::Unsupported`] on this platform.
    pub fn new() -> Result<Self, Vp8Error> {
        // Stub: the MediaCodec body is Android-only.
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 decoder is not available on this platform — remote video is counted, not decoded, until it runs on Android"
                .to_string(),
        ))
    }

    /// Whether the decoder has been configured yet — i.e.
    /// whether it has seen a keyframe. Host stub: never
    /// configured, there is no decoder.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        false
    }

    /// Decode one complete VP8 frame. Returns the decoded RGBA
    /// frame, or `None` when the input needs more data to produce
    /// a frame.
    ///
    /// # Errors
    ///
    /// Returns an error when the codec is unavailable or the
    /// input is not a decodable VP8 frame.
    pub fn decode(&mut self, _data: &[u8]) -> Result<Option<DecodedFrame>, Vp8Error> {
        Err(Vp8Error::Unsupported(
            "the Android MediaCodec VP8 decoder is not available on this platform".to_string(),
        ))
    }

    /// Output buffers produced since the last call that could
    /// not be converted. Host stub: there is no decoder, so
    /// always zero.
    #[must_use]
    pub fn take_dropped_outputs(&mut self) -> u64 {
        0
    }
}

/// Whether this device can VP8-encode call video. `false` on
/// any non-Android platform: the host build has no `MediaCodec`
/// encoder at all.
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn vp8_encoder_supported() -> bool {
    // Stub: the MediaCodec implementation is Android-only. It
    // must stay `false` while the encoder constructor above
    // still fails, or the pipeline would try to send video
    // through a codec that is not there.
    false
}

/// The largest resolution this device can VP8-encode, as
/// `(width, height)`. `(0, 0)` on any non-Android platform —
/// callers treat that as "unknown, do not assume any size".
#[cfg(not(target_os = "android"))]
#[must_use]
pub fn max_supported_resolution() -> (u32, u32) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "android"))]
    #[test]
    fn encoder_reports_unavailable_honestly_on_host() {
        assert!(!vp8_encoder_supported());
        assert_eq!(max_supported_resolution(), (0, 0));
        assert!(matches!(
            Vp8Encoder::new(1280, 720, 30, 2_500_000),
            Err(Vp8Error::Unsupported(_))
        ));
        assert!(matches!(Vp8Decoder::new(), Err(Vp8Error::Unsupported(_))));
    }

    #[test]
    fn encoder_rejects_zero_dimensions_before_claiming_unsupported() {
        assert!(matches!(
            Vp8Encoder::new(0, 720, 30, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        assert!(matches!(
            Vp8Encoder::new(1280, 0, 30, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        assert!(matches!(
            Vp8Encoder::new(1280, 720, 0, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        assert!(matches!(
            Vp8Encoder::new(1280, 720, 30, 0),
            Err(Vp8Error::InvalidInput(_))
        ));
    }

    #[test]
    fn encoder_rejects_odd_dimensions() {
        // The even-size check runs before any platform check, on
        // every platform: VP8 encoders need even sizes, and the
        // caller must hear that instead of "unsupported".
        assert!(matches!(
            Vp8Encoder::new(641, 480, 30, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        assert!(matches!(
            Vp8Encoder::new(640, 479, 30, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
    }

    #[test]
    fn encoder_and_assembler_reject_oversized_inputs() {
        assert!(matches!(
            Vp8Encoder::new(16382, 16382, 30, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        assert!(matches!(
            Vp8Encoder::new(1280, 720, u32::MAX, 2_500_000),
            Err(Vp8Error::InvalidInput(_))
        ));
        let mut assembler = Vp8FrameAssembler::new();
        assert!(
            assembler
                .feed(&vec![0u8; MAX_VP8_FRAME_BYTES + 1])
                .is_none()
        );
        assert_eq!(assembler.dropped_packets(), 1);
        assert!(
            yuv_buffer_to_rgba(
                &[0u8; 6],
                16383,
                16383,
                COLOR_FORMAT_YUV420_PLANAR,
                16383,
                16383
            )
            .is_none()
        );
    }

    #[test]
    fn vp8_errors_are_human_readable() {
        let error = Vp8Error::Unsupported("no MediaCodec VP8 encoder".to_string());
        assert!(error.to_string().contains("no MediaCodec VP8 encoder"));
        let error = Vp8Error::Encode("configure failed".to_string());
        assert!(error.to_string().contains("configure failed"));
        let error = Vp8Error::Decode("bad frame".to_string());
        assert!(error.to_string().contains("bad frame"));
        let error = Vp8Error::InvalidInput("short planes".to_string());
        assert!(error.to_string().contains("short planes"));
    }

    #[test]
    fn keyframe_dimensions_parse_from_a_synthetic_header() {
        // Frame type 0 (keyframe, bit 0), version 0, show_frame
        // 1 (bit 4): byte 0 = 0x10. Partition size 0. Start
        // code 9d 01 2a. Width 640 (0x0280 LE), height 480
        // (0x01e0 LE).
        let header = [0x10u8, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01];
        assert_eq!(parse_vp8_keyframe_dimensions(&header), Some((640, 480)));
        // Interframe (bit 0 set) is not a keyframe.
        let mut inter = header;
        inter[0] = 0x11;
        assert_eq!(parse_vp8_keyframe_dimensions(&inter), None);
        // Bad start code is not a keyframe.
        let mut bad = header;
        bad[3] = 0x00;
        assert_eq!(parse_vp8_keyframe_dimensions(&bad), None);
        // Truncated and empty inputs are not keyframes.
        assert_eq!(parse_vp8_keyframe_dimensions(&header[..9]), None);
        assert_eq!(parse_vp8_keyframe_dimensions(&[]), None);
        // Zero dimensions are not a size to configure with.
        let mut zero = header;
        zero[6] = 0;
        zero[7] = 0;
        assert_eq!(parse_vp8_keyframe_dimensions(&zero), None);
        // Odd sizes parse (the encoder rejects them, the parser
        // reports what the bitstream says).
        let mut odd = header;
        odd[6] = 0x81;
        assert_eq!(parse_vp8_keyframe_dimensions(&odd), Some((641, 480)));
    }

    #[test]
    fn yuv_buffer_to_rgba_handles_planar_and_semiplanar() {
        // 2x2 black frame, tight strides: Y=16, U=V=128.
        let planar = [16u8, 16, 16, 16, 128, 128];
        let rgba = yuv_buffer_to_rgba(&planar, 2, 2, COLOR_FORMAT_YUV420_PLANAR, 2, 2).unwrap();
        assert_eq!(
            rgba,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255]
        );
        // Same frame as NV12: Y, then interleaved UV.
        let semiplanar = [16u8, 16, 16, 16, 128, 128];
        let rgba =
            yuv_buffer_to_rgba(&semiplanar, 2, 2, COLOR_FORMAT_YUV420_SEMI_PLANAR, 2, 2).unwrap();
        assert_eq!(
            rgba,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255]
        );
        // White frame: Y=235.
        let white = [235u8, 235, 235, 235, 128, 128];
        let rgba = yuv_buffer_to_rgba(&white, 2, 2, COLOR_FORMAT_YUV420_PLANAR, 2, 2).unwrap();
        assert_eq!(
            rgba,
            vec![
                254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255
            ]
        );
        // Strides wider than the width are honoured (padding
        // bytes skipped, not read as pixels).
        let padded = [16u8, 16, 0, 0, 16, 16, 0, 0, 128, 0, 128, 0];
        let rgba = yuv_buffer_to_rgba(&padded, 2, 2, COLOR_FORMAT_YUV420_PLANAR, 4, 2).unwrap();
        assert_eq!(
            rgba,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255]
        );
        // Unknown colour format, zero dimensions and short
        // buffers are rejected, never read out of bounds.
        assert!(yuv_buffer_to_rgba(&planar, 2, 2, 99, 2, 2).is_none());
        assert!(yuv_buffer_to_rgba(&planar, 0, 2, COLOR_FORMAT_YUV420_PLANAR, 2, 2).is_none());
        assert!(yuv_buffer_to_rgba(&planar[..4], 2, 2, COLOR_FORMAT_YUV420_PLANAR, 2, 2).is_none());
        // A zero stride falls back to the width.
        let rgba = yuv_buffer_to_rgba(&planar, 2, 2, COLOR_FORMAT_YUV420_PLANAR, 0, 0).unwrap();
        assert_eq!(rgba.len(), 16);
    }

    #[test]
    fn yuv_buffer_to_rgba_handles_flexible_and_qcom_32m_output() {
        // Regression: Codec2 decoders (the standard stack on
        // Android 10+, including the VP8 decoders on Android 16
        // phones) report COLOR_FormatYUV420Flexible as their
        // output format and emit NV12 buffers for it. The old
        // code accepted only planar 19 and semi-planar 21, so
        // every remote frame from such a decoder was dropped in
        // `yuv_buffer_to_rgba` — remote video never displayed
        // while the pipeline counted the frames as decoded.
        // Same NV12 frame as the semi-planar case, reported as
        // flexible: it must convert, not vanish.
        let nv12 = [16u8, 16, 16, 16, 128, 128];
        let rgba = yuv_buffer_to_rgba(&nv12, 2, 2, COLOR_FORMAT_YUV420_FLEXIBLE, 2, 2).unwrap();
        assert_eq!(
            rgba,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255],
            "flexible output is NV12"
        );
        // Qualcomm's 32m variant: same NV12 layout, but the row
        // stride (32) and slice height (32) are 32-aligned, so
        // the Y plane is 32x32 bytes and the UV plane starts at
        // byte 1024 with a 16-byte row stride. Padding bytes are
        // skipped, not read as pixels.
        let mut qcom = vec![0u8; 32 * 32 + 16 * 16 * 2];
        // Y = 16 (black) at the four pixel positions.
        qcom[0] = 16;
        qcom[1] = 16;
        qcom[32] = 16;
        qcom[33] = 16;
        // Interleaved UV = 128 at the chroma sample.
        qcom[1024] = 128;
        qcom[1025] = 128;
        let rgba = yuv_buffer_to_rgba(
            &qcom,
            2,
            2,
            COLOR_FORMAT_QCOM_YUV420_SEMI_PLANAR_32M,
            32,
            32,
        )
        .unwrap();
        assert_eq!(
            rgba,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255],
            "QCOM 32m output is NV12 with aligned stride"
        );
        // A genuinely unknown format is still rejected, never
        // misread as NV12.
        assert!(yuv_buffer_to_rgba(&nv12, 2, 2, 99, 2, 2).is_none());
        assert!(yuv_buffer_to_rgba(&nv12, 2, 2, 0x7F00_0789, 2, 2).is_none());
    }

    #[test]
    fn frame_assembler_frames_on_the_s_bit() {
        use rtc::rtp::packetizer::Payloader;
        // Two single-packet frames, packetised the way RTP
        // would: the first is delivered when the second starts;
        // the last is dropped (documented one-frame delay, same
        // as the desktop assembler). The second frame is 3 bytes
        // on purpose: `Vp8Packet::depacketize` rejects payloads
        // shorter than 4 bytes, and a 2-byte frame packetises to
        // a 3-byte payload (1 descriptor byte + 2 frame bytes),
        // which is dropped as unparseable — a real VP8 frame is
        // never 2 bytes.
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let first = payloader
            .payload(1200, &bytes::Bytes::from_static(&[1, 2, 3]))
            .unwrap();
        let second = payloader
            .payload(1200, &bytes::Bytes::from_static(&[4, 5, 6]))
            .unwrap();
        let mut assembler = Vp8FrameAssembler::new();
        assert_eq!(assembler.feed(&first[0]), None);
        assert_eq!(assembler.feed(&second[0]), Some(vec![1, 2, 3]));
        // A mid-frame packet with no frame start is dropped.
        let mut assembler = Vp8FrameAssembler::new();
        assert_eq!(assembler.feed(&[0x00, 9, 9]), None);
        assert_eq!(assembler.dropped_packets(), 1);
        // An unparseable payload is dropped, never decoded.
        assert_eq!(assembler.feed(&[]), None);
        assert_eq!(assembler.dropped_packets(), 2);
    }
}
