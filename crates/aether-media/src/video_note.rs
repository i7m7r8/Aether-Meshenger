//! Round video messages (Telegram-style video notes): record short
//! square video, play it back, and frame the VP8 packets for the
//! media transfer path.
//!
//! A video note is a square VP8 stream of any length the user
//! chooses to record (no fixed duration cap; bounded only by
//! device storage/memory), recorded
//! from the front camera through the existing [`VideoCapture`] API
//! and encoded with the existing VP8 encoder — the pure-Rust
//! `crate::vp8::Vp8Encoder` on desktop, the `MediaCodec` hardware
//! encoder ([`crate::android_vp8::Vp8Encoder`]) on Android. The
//! camera frame is centre-cropped to a square first
//! ([`square_crop`]); the round mask is UI-side, so playback just
//! decodes frames and hands them to the UI.
//!
//! # File format
//!
//! The framed bytes are a small container of raw VP8 frames (no
//! `WebM` muxing — the app has no muxer, and the receiver only needs
//! the frames in order):
//!
//! ```text
//! magic "YZVP8N1\n" (8 bytes) | width u16 LE | height u16 LE
//! | fps u8 | frames: u32 LE length | u8 flags (bit 0 = keyframe)
//! | VP8 frame bytes, repeated.
//! ```
//!
//! Width and height are always equal (square) and even (VP8 needs
//! even dimensions; the crop aligns to even).
//!
//! # Sending
//!
//! A finished [`VideoNote`] is sent through the app's existing
//! media path — `send_media_bytes(state, &note.file_name(),
//! &note.to_bytes(), note.transfer_kind(), Some(path))` — which
//! stores the `MediaRecord`, the `MessageRecord` (kind
//! `"video_note"`), and transfers the bytes in 64 KiB chunks over
//! P2P. The in-memory message kind for the note is
//! `MessageKind::VideoNote { media_id, duration_secs }` (see
//! `INTEGRATION-media.md` for the exact wiring). As with voice
//! notes, the stored-note transfer itself is the app's existing
//! path; the ratchet-encrypted media frame path covers live call
//! frames, and wiring stored-note bytes through it is a
//! coordinator follow-up, not something this module can do — it
//! has no access to the conversation's ratchet root.

use crate::capture::{CaptureError, VideoCapture};
use crate::video::VideoFrame;
#[cfg(target_os = "android")]
use crate::video::rgba_to_i420;
use crate::{MediaError, Result};

/// Side of the square a video note records at, in pixels.
pub const VIDEO_NOTE_SIZE: u32 = 480;

/// Frame rate of a video note.
pub const VIDEO_NOTE_FPS: u32 = 30;

/// Legacy sentinel kept for source compatibility: video
/// notes have **no fixed duration cap** — the recorder runs
/// until the user stops it (bounded only by storage/memory).
/// One year of seconds, chosen so legacy arithmetic such as
/// `(VIDEO_NOTE_MAX_SECONDS + 5) * 1000` cannot overflow and
/// any UI auto-stop keyed on it never fires in practice. Do
/// not use it as a recording limit or progress denominator.
pub const VIDEO_NOTE_MAX_SECONDS: u64 = 365 * 24 * 60 * 60;

/// Legacy frame-count counterpart of
/// [`VIDEO_NOTE_MAX_SECONDS`]; not enforced anywhere.
#[expect(clippy::cast_possible_truncation)]
// 31_536_000 s at 30 fps = 946_080_000 frames, which fits
// even a 32-bit usize: the `as` casts cannot truncate.
pub const VIDEO_NOTE_MAX_FRAMES: usize = VIDEO_NOTE_MAX_SECONDS as usize * VIDEO_NOTE_FPS as usize;

/// Magic bytes at the start of a framed video-note file.
pub const VIDEO_NOTE_MAGIC: &[u8; 8] = b"YZVP8N1\n";

/// Bitrate of the VP8 encoder for a video note, in bits per second.
pub const VIDEO_NOTE_BITRATE_BPS: u32 = 800_000;

/// Camera capture size the recorder asks for first (landscape);
/// the square crop takes the centre 480x480 out of it.
pub const VIDEO_NOTE_CAPTURE_WIDTH: u32 = 640;

/// Camera capture height the recorder asks for first.
pub const VIDEO_NOTE_CAPTURE_HEIGHT: u32 = 480;

/// Fallback capture size when the camera cannot do 640x480.
pub const VIDEO_NOTE_CAPTURE_FALLBACK: u32 = 320;

/// MIME type reported for a video-note file (raw VP8 frames).
pub const VIDEO_NOTE_MIME: &str = "video/x-vnd.on2.vp8";

/// Kind string the app's media path stores for a video note
/// (`MediaRecord.kind` / `MessageRecord.kind`).
pub const VIDEO_NOTE_KIND: &str = "video_note";

/// One VP8 frame of a video note, in the unified form both the
/// desktop encoder and the Android `MediaCodec` encoder produce.
#[derive(Clone, Debug)]
pub struct VideoNoteFrame {
    /// Raw VP8 frame bytes, starting at the frame tag.
    pub data: Vec<u8>,
    /// Whether this frame is a keyframe (a receiver can start
    /// decoding from it).
    pub keyframe: bool,
}

/// Centre-crop a frame to a square. The side is the smaller of
/// width and height; for I420 frames the side and the crop origin
/// are aligned down to even (chroma planes are half-resolution,
/// so an odd crop would shift the chroma). Returns the cropped
/// frame in the same pixel format.
///
/// # Errors
///
/// Returns [`MediaError::Invalid`] for a zero dimension, a frame
/// too short for its format, or an unsupported pixel format
/// (only `"I420"` and `"RGBA"` are cropped).
pub fn square_crop(frame: &VideoFrame) -> Result<VideoFrame> {
    if frame.width == 0 || frame.height == 0 {
        return Err(MediaError::Invalid(
            "cannot square-crop a zero-size frame".to_string(),
        ));
    }
    match frame.format.as_str() {
        "RGBA" => square_crop_rgba(frame),
        "I420" => square_crop_i420(frame),
        other => Err(MediaError::Invalid(format!(
            "cannot square-crop pixel format {other}"
        ))),
    }
}

/// Centre-crop an RGBA frame to a square.
fn square_crop_rgba(frame: &VideoFrame) -> Result<VideoFrame> {
    let side = frame.width.min(frame.height);
    let want = usize::try_from(side)
        .unwrap_or(usize::MAX)
        .saturating_mul(usize::try_from(side).unwrap_or(usize::MAX))
        .saturating_mul(4);
    if frame.data.len() < want {
        return Err(MediaError::Invalid(format!(
            "short RGBA frame: {} bytes for {}x{}",
            frame.data.len(),
            frame.width,
            frame.height
        )));
    }
    let x0 = (frame.width - side) / 2;
    let y0 = (frame.height - side) / 2;
    let width = usize::try_from(frame.width).unwrap_or(0);
    let side_usize = usize::try_from(side).unwrap_or(0);
    let x0_usize = usize::try_from(x0).unwrap_or(0);
    let y0_usize = usize::try_from(y0).unwrap_or(0);
    let mut data = Vec::with_capacity(side_usize * side_usize * 4);
    for row in 0..side_usize {
        let start = (y0_usize + row) * width * 4 + x0_usize * 4;
        data.extend_from_slice(&frame.data[start..start + side_usize * 4]);
    }
    Ok(VideoFrame {
        width: side,
        height: side,
        format: "RGBA".to_string(),
        data,
    })
}

/// Centre-crop an I420 frame to a square, with the side and the
/// crop origin aligned down to even so the chroma planes stay
/// aligned.
fn square_crop_i420(frame: &VideoFrame) -> Result<VideoFrame> {
    if frame.data.len() < VideoFrame::i420_len(frame.width, frame.height) {
        return Err(MediaError::Invalid(format!(
            "short I420 frame: {} bytes for {}x{}",
            frame.data.len(),
            frame.width,
            frame.height
        )));
    }
    let mut side = frame.width.min(frame.height);
    // Even side: VP8 needs even dimensions, and even chroma.
    side &= !1;
    if side == 0 {
        return Err(MediaError::Invalid(
            "frame is too small to square-crop to an even size".to_string(),
        ));
    }
    let x0 = ((frame.width - side) / 2) & !1;
    let y0 = ((frame.height - side) / 2) & !1;
    let width = usize::try_from(frame.width).unwrap_or(0);
    let height = usize::try_from(frame.height).unwrap_or(0);
    let side_usize = usize::try_from(side).unwrap_or(0);
    let x0_usize = usize::try_from(x0).unwrap_or(0);
    let y0_usize = usize::try_from(y0).unwrap_or(0);
    let y_len = width * height;
    let uv_width = width.div_ceil(2);
    let uv_height = height.div_ceil(2);
    let uv_len = uv_width * uv_height;
    let mut data = Vec::with_capacity(VideoFrame::i420_len(side, side));
    // Luma plane.
    for row in 0..side_usize {
        let start = (y0_usize + row) * width + x0_usize;
        data.extend_from_slice(&frame.data[start..start + side_usize]);
    }
    // Chroma planes: half resolution, same crop halved.
    let half_side = side_usize / 2;
    let chroma_left = x0_usize / 2;
    let chroma_top = y0_usize / 2;
    for plane in 0..2 {
        let base = y_len + plane * uv_len;
        for row in 0..half_side {
            let start = base + (chroma_top + row) * uv_width + chroma_left;
            data.extend_from_slice(&frame.data[start..start + half_side]);
        }
    }
    Ok(VideoFrame {
        width: side,
        height: side,
        format: "I420".to_string(),
        data,
    })
}

/// A finished video note: square VP8 frames plus the metadata the
/// UI and the send path need.
#[derive(Clone, Debug)]
pub struct VideoNote {
    /// VP8 frames in order; the first is always a keyframe.
    frames: Vec<VideoNoteFrame>,
    /// Square side in pixels (width == height).
    size: u32,
    /// Frames per second the note was recorded at.
    fps: u32,
}

impl VideoNote {
    /// Build a note from encoded frames. The first frame must be
    /// a keyframe (a receiver can only start decoding there).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when there are no frames,
    /// a frame is empty, the size is zero or odd, the frame rate
    /// is zero, or the first frame is not a keyframe.
    pub fn from_frames(frames: Vec<VideoNoteFrame>, size: u32, fps: u32) -> Result<Self> {
        if frames.is_empty() {
            return Err(MediaError::Invalid(
                "video note has no VP8 frames".to_string(),
            ));
        }
        if size == 0 || !size.is_multiple_of(2) {
            return Err(MediaError::Invalid(format!(
                "video-note size must be non-zero and even, got {size}"
            )));
        }
        if fps == 0 {
            return Err(MediaError::Invalid(
                "video-note frame rate must be non-zero".to_string(),
            ));
        }
        if frames.iter().any(|frame| frame.data.is_empty()) {
            return Err(MediaError::Invalid(
                "video note contains an empty VP8 frame".to_string(),
            ));
        }
        if !frames[0].keyframe {
            return Err(MediaError::Invalid(
                "video note must start with a keyframe".to_string(),
            ));
        }
        Ok(Self { frames, size, fps })
    }

    /// Parse framed video-note bytes (see the module docs) back
    /// into a note.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when the bytes are not a
    /// video-note file, a frame is truncated, or the framed note
    /// fails [`Self::from_frames`] validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < VIDEO_NOTE_MAGIC.len() + 5
            || &bytes[..VIDEO_NOTE_MAGIC.len()] != VIDEO_NOTE_MAGIC
        {
            return Err(MediaError::Invalid(
                "not a aether video-note file".to_string(),
            ));
        }
        let width = u16::from_le_bytes([bytes[8], bytes[9]]);
        let height = u16::from_le_bytes([bytes[10], bytes[11]]);
        let fps = bytes[12];
        if u32::from(width) != u32::from(height) {
            return Err(MediaError::Invalid(format!(
                "video note must be square, got {width}x{height}"
            )));
        }
        let mut frames = Vec::new();
        let mut offset = VIDEO_NOTE_MAGIC.len() + 5;
        while offset < bytes.len() {
            if offset + 5 > bytes.len() {
                return Err(MediaError::Invalid(
                    "video-note frame header is truncated".to_string(),
                ));
            }
            let len = u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            let flags = bytes[offset + 4];
            offset += 5;
            if offset + len > bytes.len() {
                return Err(MediaError::Invalid(
                    "video-note frame is truncated".to_string(),
                ));
            }
            frames.push(VideoNoteFrame {
                data: bytes[offset..offset + len].to_vec(),
                keyframe: flags & 0x01 != 0,
            });
            offset += len;
        }
        Self::from_frames(frames, u32::from(width), u32::from(fps))
    }

    /// Frame the note's VP8 frames into video-note file bytes
    /// (see the module docs).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VIDEO_NOTE_MAGIC);
        out.extend_from_slice(&u16::try_from(self.size).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(&u16::try_from(self.size).unwrap_or(u16::MAX).to_le_bytes());
        out.push(u8::try_from(self.fps).unwrap_or(u8::MAX));
        for frame in &self.frames {
            out.extend_from_slice(
                &u32::try_from(frame.data.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.push(u8::from(frame.keyframe));
            out.extend_from_slice(&frame.data);
        }
        out
    }

    /// VP8 frames in order.
    #[must_use]
    pub fn frames(&self) -> &[VideoNoteFrame] {
        &self.frames
    }

    /// Square side in pixels.
    #[must_use]
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Frames per second.
    #[must_use]
    pub fn fps(&self) -> u32 {
        self.fps
    }

    /// Number of frames in the note.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Duration in milliseconds, from the frame count and rate.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        u64::try_from(self.frames.len()).unwrap_or(u64::MAX) * 1000 / u64::from(self.fps)
    }

    /// Duration in whole seconds, rounded to the nearest second
    /// (at least 1 for a non-empty note). This is the
    /// `duration_secs` of `MessageKind::VideoNote`.
    #[must_use]
    pub fn duration_secs(&self) -> u64 {
        ((self.duration_millis() + 500) / 1000).max(1)
    }

    /// File name for storing / sending the note.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("video-note-{}.vp8", uuid::Uuid::now_v7())
    }

    /// Kind string for the app's media path (see
    /// [`VIDEO_NOTE_KIND`]).
    #[must_use]
    pub fn transfer_kind(&self) -> &'static str {
        VIDEO_NOTE_KIND
    }
}

/// Records a video note from a camera: one frame at a time,
/// centre-cropped to a square and VP8-encoded. The caller drives
/// the loop (so the UI thread can stop it on a tap) and calls
/// [`Self::finish`] to get the note.
///
/// The recorder owns the camera for its whole lifetime; drop it
/// (or finish it) to release the device. On desktop the encoder
/// is the pure-Rust VP8 encoder; on Android it is the `MediaCodec`
/// hardware encoder, fed with the YUV planes converted from the
/// camera's RGBA frames.
pub struct VideoNoteRecorder {
    capture: Box<dyn VideoCapture>,
    #[cfg(not(target_os = "android"))]
    encoder: Option<crate::vp8::Vp8Encoder>,
    #[cfg(target_os = "android")]
    encoder: Option<crate::android_vp8::Vp8Encoder>,
    frames: Vec<VideoNoteFrame>,
    /// Square side the encoder was created at, once the first
    /// frame has been encoded.
    encoded_size: Option<u32>,
    /// Presentation timestamp for the next Android frame, in
    /// microseconds (desktop ignores it).
    #[cfg(target_os = "android")]
    pts_us: i64,
}

impl VideoNoteRecorder {
    /// Open the camera and start a recording. Asks for
    /// 640x480 first (the square crop takes the centre 480x480)
    /// and falls back to 320x240 when the camera cannot do that.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::CaptureUnavailable`] when the camera
    /// cannot be started at either size.
    pub fn new(mut capture: Box<dyn VideoCapture>) -> Result<Self> {
        let started = capture
            .start(
                VIDEO_NOTE_CAPTURE_WIDTH,
                VIDEO_NOTE_CAPTURE_HEIGHT,
                VIDEO_NOTE_FPS,
            )
            .or_else(|_| {
                capture.start(
                    VIDEO_NOTE_CAPTURE_FALLBACK,
                    VIDEO_NOTE_CAPTURE_FALLBACK,
                    VIDEO_NOTE_FPS,
                )
            });
        if let Err(error) = started {
            return Err(match error {
                CaptureError::Unavailable(why) | CaptureError::Device(why) => {
                    MediaError::CaptureUnavailable(why)
                }
            });
        }
        Ok(Self {
            capture,
            encoder: None,
            frames: Vec::new(),
            encoded_size: None,
            #[cfg(target_os = "android")]
            pts_us: 0,
        })
    }

    /// Capture and encode one camera frame. Always returns
    /// `Ok(true)` on success: there is no duration cap, so
    /// recording continues until the caller calls
    /// [`Self::finish`]. When the camera
    /// has no frame ready yet this returns `Ok(true)` without
    /// recording anything; the caller should wait briefly and
    /// retry rather than busy-looping.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::CaptureUnavailable`] when the camera
    /// fails, and [`MediaError::Media`] when VP8 encoding fails.
    pub fn record_frame(&mut self) -> Result<bool> {
        let Some(frame) = self.capture.next_frame().map_err(|error| match error {
            CaptureError::Unavailable(why) | CaptureError::Device(why) => {
                MediaError::CaptureUnavailable(why)
            }
        })?
        else {
            return Ok(true);
        };
        let cropped = square_crop(&frame)?;
        let size = cropped.width;
        self.encode_frame(&cropped, size)?;
        Ok(true)
    }

    /// Encode one square-cropped frame, creating the encoder for
    /// its size on first use.
    #[cfg(not(target_os = "android"))]
    fn encode_frame(&mut self, frame: &VideoFrame, size: u32) -> Result<()> {
        if self.encoder.is_none() {
            self.encoder = Some(crate::vp8::Vp8Encoder::new(
                size,
                size,
                VIDEO_NOTE_FPS,
                VIDEO_NOTE_BITRATE_BPS,
            )?);
            self.encoded_size = Some(size);
        }
        let encoder = self
            .encoder
            .as_mut()
            .ok_or_else(|| MediaError::Media("video-note encoder was not created".to_string()))?;
        if let Some(encoded) = encoder.encode(frame)? {
            self.frames.push(VideoNoteFrame {
                data: encoded.data,
                keyframe: encoded.keyframe,
            });
        }
        Ok(())
    }

    /// Encode one square-cropped frame on Android: convert the
    /// camera's RGBA frame to YUV planes and feed the `MediaCodec`
    /// encoder. The encoder may return no frame for an input
    /// (hardware latency); those inputs are dropped, not faked.
    #[cfg(target_os = "android")]
    fn encode_frame(&mut self, frame: &VideoFrame, size: u32) -> Result<()> {
        if self.encoder.is_none() {
            self.encoder = Some(
                crate::android_vp8::Vp8Encoder::new(
                    size,
                    size,
                    VIDEO_NOTE_FPS,
                    VIDEO_NOTE_BITRATE_BPS,
                )
                .map_err(|e| MediaError::Media(e.to_string()))?,
            );
            self.encoded_size = Some(size);
        }
        let Some((y, u, v)) = rgba_to_i420(frame) else {
            return Err(MediaError::Media(format!(
                "cannot convert {}x{} {} frame to I420",
                frame.width, frame.height, frame.format
            )));
        };
        let pts_us = self.pts_us;
        self.pts_us += 1_000_000 / i64::from(VIDEO_NOTE_FPS);
        let encoder = self
            .encoder
            .as_mut()
            .ok_or_else(|| MediaError::Media("video-note encoder was not created".to_string()))?;
        let encoded = encoder
            .encode_yuv420_planar(&y, &u, &v, pts_us)
            .map_err(|e| MediaError::Media(e.to_string()))?;
        for frame in encoded {
            self.frames.push(VideoNoteFrame {
                data: frame.data,
                keyframe: frame.is_keyframe,
            });
        }
        Ok(())
    }

    /// Frames recorded so far.
    #[must_use]
    pub fn frames_recorded(&self) -> usize {
        self.frames.len()
    }

    /// Duration recorded so far, in milliseconds.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        u64::try_from(self.frames.len()).unwrap_or(u64::MAX) * 1000 / u64::from(VIDEO_NOTE_FPS)
    }

    /// Finish the recording, stop the camera, and return the
    /// note. The encoder's trailing frames are flushed first, so
    /// a note recorded on Android keeps its last frames.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Invalid`] when nothing was recorded.
    pub fn finish(mut self) -> Result<VideoNote> {
        self.capture.stop();
        #[cfg(target_os = "android")]
        {
            if let Some(encoder) = self.encoder.as_mut() {
                if let Ok(trailing) = encoder.flush() {
                    for frame in trailing {
                        self.frames.push(VideoNoteFrame {
                            data: frame.data,
                            keyframe: frame.is_keyframe,
                        });
                    }
                }
            }
        }
        let size = self.encoded_size.unwrap_or(VIDEO_NOTE_SIZE);
        VideoNote::from_frames(self.frames, size, VIDEO_NOTE_FPS)
    }
}

/// Plays a video note back: decodes its VP8 frames in order and
/// hands the caller one [`VideoFrame`] at a time. The round mask
/// is UI-side; these frames are the square pictures to mask.
pub struct VideoNotePlayer {
    note: VideoNote,
    position: usize,
    /// Desktop decoder state, created on first decode.
    #[cfg(not(target_os = "android"))]
    decoder_desktop: Option<crate::vp8::Vp8Decoder>,
    /// Android decoder state, created on first decode.
    #[cfg(target_os = "android")]
    decoder_android: Option<crate::android_vp8::Vp8Decoder>,
}

impl VideoNotePlayer {
    /// Open a player for framed video-note bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes are not a video-note file.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let note = VideoNote::from_bytes(bytes)?;
        Ok(Self::from_note(note))
    }

    /// Open a player for an already-parsed note.
    #[must_use]
    pub fn from_note(note: VideoNote) -> Self {
        Self {
            note,
            position: 0,
            #[cfg(not(target_os = "android"))]
            decoder_desktop: None,
            #[cfg(target_os = "android")]
            decoder_android: None,
        }
    }

    /// Number of frames in the note.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.note.frame_count()
    }

    /// Frames per second the note plays at.
    #[must_use]
    pub fn fps(&self) -> u32 {
        self.note.fps()
    }

    /// Duration in milliseconds.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        self.note.duration_millis()
    }

    /// Frames already decoded.
    #[must_use]
    pub fn position(&self) -> usize {
        self.position
    }

    /// Seek back to the first frame, dropping decoder state so
    /// the next decode starts clean from the keyframe (the first
    /// frame of a note is always a keyframe).
    pub fn rewind(&mut self) {
        self.position = 0;
        #[cfg(not(target_os = "android"))]
        {
            self.decoder_desktop = None;
        }
        #[cfg(target_os = "android")]
        {
            self.decoder_android = None;
        }
    }

    /// Decode every frame of the note, in order. Frames that only
    /// update references (invisible alt-ref updates) are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when a frame cannot be
    /// decoded.
    pub fn decode_all(&mut self) -> Result<Vec<VideoFrame>> {
        let mut out = Vec::with_capacity(self.note.frame_count());
        while let Some(frame) = self.decode_next()? {
            out.push(frame);
        }
        Ok(out)
    }

    /// Decode the next frame, or `Ok(None)` at the end of the
    /// note. Invisible reference-update frames are skipped
    /// internally, so `None` always means the note is over.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when a frame cannot be
    /// decoded.
    pub fn decode_next(&mut self) -> Result<Option<VideoFrame>> {
        #[cfg(not(target_os = "android"))]
        {
            self.decode_next_desktop()
        }
        #[cfg(target_os = "android")]
        {
            self.decode_next_android()
        }
    }

    /// Desktop decode path: pure-Rust VP8 decoder, I420 frames.
    #[cfg(not(target_os = "android"))]
    fn decode_next_desktop(&mut self) -> Result<Option<VideoFrame>> {
        // The decoder is stateful (it keeps reference frames), so
        // it lives on the player across calls.
        let decoder = self
            .decoder_desktop
            .get_or_insert_with(crate::vp8::Vp8Decoder::new);
        loop {
            let Some(frame) = self.note.frames().get(self.position) else {
                return Ok(None);
            };
            self.position += 1;
            match decoder.decode(&frame.data) {
                Ok(Some(picture)) => return Ok(Some(picture)),
                Ok(None) => {}
                Err(error) => {
                    return Err(MediaError::Media(format!(
                        "video-note decode failed: {error}"
                    )));
                }
            }
        }
    }

    /// Android decode path: `MediaCodec` hardware decoder, RGBA
    /// frames.
    #[cfg(target_os = "android")]
    fn decode_next_android(&mut self) -> Result<Option<VideoFrame>> {
        let decoder = match self.decoder_android.as_mut() {
            Some(decoder) => decoder,
            None => {
                let decoder = crate::android_vp8::Vp8Decoder::new()
                    .map_err(|e| MediaError::Media(e.to_string()))?;
                self.decoder_android.insert(decoder)
            }
        };
        loop {
            let Some(frame) = self.note.frames().get(self.position) else {
                return Ok(None);
            };
            self.position += 1;
            match decoder.decode(&frame.data) {
                Ok(Some(decoded)) => {
                    return Ok(Some(VideoFrame {
                        width: decoded.width,
                        height: decoded.height,
                        format: "RGBA".to_string(),
                        data: decoded.rgba,
                    }));
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(MediaError::Media(format!(
                        "video-note decode failed: {error}"
                    )));
                }
            }
        }
    }
}

/// Play / pause state machine over a [`VideoNotePlayer`]: the
/// in-bubble player drives one of these — `play`, `pause`,
/// `toggle`, `advance` one picture at a time — and the UI only
/// ever sees pictures and a progress fraction, never the decoder.
/// `advance` decodes nothing while paused, and stops playing at
/// the end of the note; `restart` seeks back to the first frame,
/// paused.
pub struct VideoNotePlayerState {
    player: VideoNotePlayer,
    playing: bool,
    /// Pictures handed out so far (invisible reference-update
    /// frames are skipped by the player, so this can lag the raw
    /// frame position).
    decoded: usize,
}

impl VideoNotePlayerState {
    /// Open a player state for framed video-note bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes are not a video-note file.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self::from_note(VideoNote::from_bytes(bytes)?))
    }

    /// Open a player state for an already-parsed note.
    #[must_use]
    pub fn from_note(note: VideoNote) -> Self {
        Self {
            player: VideoNotePlayer::from_note(note),
            playing: false,
            decoded: 0,
        }
    }

    /// Start playing: `advance` decodes the next picture.
    pub fn play(&mut self) {
        self.playing = true;
    }

    /// Pause: `advance` returns `Ok(None)` without consuming a
    /// frame until `play` is called again.
    pub fn pause(&mut self) {
        self.playing = false;
    }

    /// Flip the playing state; returns the new state.
    pub fn toggle(&mut self) -> bool {
        self.playing = !self.playing;
        self.playing
    }

    /// Whether the note is playing.
    #[must_use]
    pub fn is_playing(&self) -> bool {
        self.playing
    }

    /// Number of frames in the note.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.player.frame_count()
    }

    /// Frames per second the note plays at.
    #[must_use]
    pub fn fps(&self) -> u32 {
        self.player.fps()
    }

    /// Duration in milliseconds.
    #[must_use]
    pub fn duration_millis(&self) -> u64 {
        self.player.duration_millis()
    }

    /// Pictures handed out so far.
    #[must_use]
    pub fn decoded(&self) -> usize {
        self.decoded
    }

    /// Playback progress, 0.0 at the first frame and 1.0 at the
    /// end, from the raw frame position (not the picture count:
    /// invisible reference-update frames still advance the note).
    #[must_use]
    #[expect(clippy::cast_precision_loss)]
    pub fn progress(&self) -> f32 {
        let total = self.player.frame_count();
        if total == 0 {
            0.0
        } else {
            self.player.position() as f32 / total as f32
        }
    }

    /// Decode and return the next picture, but only while
    /// playing: while paused this returns `Ok(None)` without
    /// consuming a frame. At the end of the note this stops
    /// playing and returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::Media`] when a frame cannot be
    /// decoded.
    pub fn advance(&mut self) -> Result<Option<VideoFrame>> {
        if !self.playing {
            return Ok(None);
        }
        if let Some(picture) = self.player.decode_next()? {
            self.decoded += 1;
            Ok(Some(picture))
        } else {
            self.playing = false;
            Ok(None)
        }
    }

    /// Seek back to the first frame, paused, with the picture
    /// count reset.
    pub fn restart(&mut self) {
        self.player.rewind();
        self.playing = false;
        self.decoded = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::TestPatternSource;

    /// Fake camera: replays test-pattern frames at a fixed size.
    struct TestCamera {
        source: TestPatternSource,
        started: bool,
    }

    impl TestCamera {
        fn new(width: u32, height: u32) -> Self {
            Self {
                source: TestPatternSource::new(width, height),
                started: false,
            }
        }
    }

    impl VideoCapture for TestCamera {
        fn start(
            &mut self,
            _width: u32,
            _height: u32,
            _fps: u32,
        ) -> std::result::Result<(), CaptureError> {
            self.started = true;
            Ok(())
        }

        fn next_frame(&mut self) -> std::result::Result<Option<VideoFrame>, CaptureError> {
            if !self.started {
                return Err(CaptureError::Unavailable(
                    "test camera not started".to_string(),
                ));
            }
            Ok(Some(self.source.next_frame()))
        }

        fn stop(&mut self) {
            self.started = false;
        }
    }

    fn rgba_frame(width: u32, height: u32, fill: u8) -> VideoFrame {
        VideoFrame {
            width,
            height,
            format: "RGBA".to_string(),
            data: vec![fill; width as usize * height as usize * 4],
        }
    }

    fn i420_frame(width: u32, height: u32) -> VideoFrame {
        // Luma = row index, chroma = 128: the crop can be checked
        // by reading luma values back.
        let y_len = width as usize * height as usize;
        let uv_len = width.div_ceil(2) as usize * height.div_ceil(2) as usize;
        let mut data = Vec::with_capacity(y_len + uv_len * 2);
        for y in 0..height as usize {
            data.extend(std::iter::repeat_n(
                u8::try_from(y % 256).unwrap_or(0),
                width as usize,
            ));
        }
        data.extend(std::iter::repeat_n(128u8, uv_len * 2));
        VideoFrame {
            width,
            height,
            format: "I420".to_string(),
            data,
        }
    }

    #[test]
    fn square_crop_rgba_math() {
        // 6x4 landscape: crop the centre 4x4 (x offset 1).
        let mut frame = rgba_frame(6, 4, 0);
        for y in 0..4usize {
            for x in 0..6usize {
                let at = (y * 6 + x) * 4;
                frame.data[at] = u8::try_from(x * 10 + y).unwrap_or(0);
            }
        }
        let cropped = square_crop(&frame).unwrap();
        assert_eq!((cropped.width, cropped.height), (4, 4));
        assert_eq!(cropped.format, "RGBA");
        // Top-left of the crop is source (1, 0).
        assert_eq!(cropped.data[0], 10);
        // Bottom-right of the crop is source (4, 3).
        let last = cropped.data.len() - 4;
        assert_eq!(cropped.data[last], 4 * 10 + 3);
        // Square input is unchanged.
        let square = rgba_frame(4, 4, 77);
        let cropped = square_crop(&square).unwrap();
        assert_eq!((cropped.width, cropped.height), (4, 4));
        assert!(cropped.data.iter().all(|byte| *byte == 77));
        // Portrait 4x6: crop the centre 4x4 (y offset 1).
        let mut frame = rgba_frame(4, 6, 0);
        for y in 0..6usize {
            for x in 0..4usize {
                let at = (y * 4 + x) * 4;
                frame.data[at] = u8::try_from(y * 10 + x).unwrap_or(0);
            }
        }
        let cropped = square_crop(&frame).unwrap();
        assert_eq!((cropped.width, cropped.height), (4, 4));
        assert_eq!(cropped.data[0], 10);
    }

    #[test]
    fn square_crop_i420_math() {
        // 8x6 landscape I420: crop the centre 6x6 (x offset 1,
        // aligned down to even -> 0? (8-6)/2 = 1 -> 0).
        let frame = i420_frame(8, 6);
        let cropped = square_crop(&frame).unwrap();
        assert_eq!((cropped.width, cropped.height), (6, 6));
        assert_eq!(cropped.format, "I420");
        assert_eq!(cropped.data.len(), VideoFrame::i420_len(6, 6));
        // Luma rows are the source rows 0..6 (y0 = 0), columns
        // 0..6 (x0 = 0 after even alignment).
        assert_eq!(cropped.data[0], 0);
        assert_eq!(cropped.data[6], 1);
        // Odd sizes align down to even: 7x5 -> 4x4.
        let frame = i420_frame(7, 5);
        let cropped = square_crop(&frame).unwrap();
        assert_eq!((cropped.width, cropped.height), (4, 4));
        assert_eq!(cropped.data.len(), VideoFrame::i420_len(4, 4));
        // A 1x1 frame is too small for an even crop.
        let frame = i420_frame(1, 1);
        assert!(square_crop(&frame).is_err());
        // Unknown format and zero size are errors, never a panic.
        let bad = VideoFrame {
            width: 4,
            height: 4,
            format: "NV12".to_string(),
            data: vec![0u8; 24],
        };
        assert!(square_crop(&bad).is_err());
        let zero = rgba_frame(0, 4, 0);
        assert!(square_crop(&zero).is_err());
    }

    #[test]
    fn video_note_framing_round_trip() {
        let frames = vec![
            VideoNoteFrame {
                data: vec![0x9d, 0x01, 0x2a, 1, 2, 3],
                keyframe: true,
            },
            VideoNoteFrame {
                data: vec![7u8; 20],
                keyframe: false,
            },
        ];
        let note = VideoNote::from_frames(frames, 480, 30).unwrap();
        assert_eq!(note.size(), 480);
        assert_eq!(note.fps(), 30);
        assert_eq!(note.duration_millis(), 66);
        assert_eq!(note.duration_secs(), 1);
        assert_eq!(note.transfer_kind(), "video_note");
        assert_eq!(
            std::path::Path::new(&note.file_name())
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("vp8")
        );
        let bytes = note.to_bytes();
        assert_eq!(&bytes[..8], VIDEO_NOTE_MAGIC);
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 480);
        assert_eq!(bytes[12], 30);
        let parsed = VideoNote::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.frame_count(), 2);
        assert_eq!(parsed.frames()[0].data, vec![0x9d, 0x01, 0x2a, 1, 2, 3]);
        assert!(parsed.frames()[0].keyframe);
        assert!(!parsed.frames()[1].keyframe);
        // Rejects: bad magic, non-square, empty, no keyframe first.
        assert!(VideoNote::from_bytes(&[]).is_err());
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(VideoNote::from_bytes(&bad).is_err());
        assert!(VideoNote::from_frames(Vec::new(), 480, 30).is_err());
        assert!(
            VideoNote::from_frames(
                vec![VideoNoteFrame {
                    data: vec![1u8; 4],
                    keyframe: false
                }],
                480,
                30
            )
            .is_err()
        );
        assert!(
            VideoNote::from_frames(
                vec![VideoNoteFrame {
                    data: vec![1u8; 4],
                    keyframe: true
                }],
                481,
                30
            )
            .is_err()
        );
        // Truncated frame body.
        let mut truncated = bytes.clone();
        truncated.truncate(truncated.len() - 3);
        assert!(VideoNote::from_bytes(&truncated).is_err());
    }

    #[test]
    fn duration_math() {
        // 30 frames at 30 fps = 1000 ms = 1 s.
        let frames: Vec<VideoNoteFrame> = (0..30u32)
            .map(|i| VideoNoteFrame {
                data: vec![u8::try_from(i + 1).unwrap_or(u8::MAX); 8],
                keyframe: i == 0,
            })
            .collect();
        let note = VideoNote::from_frames(frames, 480, 30).unwrap();
        assert_eq!(note.duration_millis(), 1000);
        assert_eq!(note.duration_secs(), 1);
        // 45 frames at 30 fps = 1500 ms -> 2 s (nearest).
        let frames: Vec<VideoNoteFrame> = (0..45u32)
            .map(|i| VideoNoteFrame {
                data: vec![u8::try_from(i + 1).unwrap_or(u8::MAX); 8],
                keyframe: i == 0,
            })
            .collect();
        let note = VideoNote::from_frames(frames, 480, 30).unwrap();
        assert_eq!(note.duration_secs(), 2);
    }

    #[test]
    fn encode_decode_round_trip() {
        // Record 5 frames from a 320x240 test camera (cropped to
        // 240x240), encode VP8, frame the note, parse it back and
        // decode every frame: the decoded pictures must be square
        // and change over time.
        let camera = TestCamera::new(320, 240);
        let mut recorder = VideoNoteRecorder::new(Box::new(camera)).unwrap();
        for _ in 0..5 {
            assert!(recorder.record_frame().unwrap());
        }
        assert_eq!(recorder.frames_recorded(), 5);
        let note = recorder.finish().unwrap();
        assert_eq!(note.size(), 240);
        assert_eq!(note.frame_count(), 5);
        assert!(note.frames()[0].keyframe);
        assert_eq!(&note.frames()[0].data[3..6], &[0x9d, 0x01, 0x2a]);
        let bytes = note.to_bytes();
        let parsed = VideoNote::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.size(), 240);
        let mut player = VideoNotePlayer::from_note(parsed);
        let frames = player.decode_all().unwrap();
        assert!(!frames.is_empty(), "at least the keyframe decodes");
        for frame in &frames {
            assert_eq!((frame.width, frame.height), (240, 240));
            assert_eq!(frame.format, "I420");
        }
        // Decoded pictures differ across the note (the test
        // pattern advances every frame).
        if frames.len() > 1 {
            assert_ne!(frames[0].data, frames[frames.len() - 1].data);
        }
    }

    #[test]
    fn no_fixed_duration_cap() {
        // Legacy sentinels are effectively unreachable, and a
        // note far past the old 60 s / 1800-frame cap builds,
        // frames, and parses back whole.
        const _: () = assert!(VIDEO_NOTE_MAX_SECONDS > 60);
        const _: () = assert!(VIDEO_NOTE_MAX_FRAMES > 1800);
        let frames: Vec<VideoNoteFrame> = (0..100_000)
            .map(|i| VideoNoteFrame {
                data: vec![0x9d, 0x01, 0x2a, 1],
                keyframe: i == 0,
            })
            .collect();
        let note = VideoNote::from_frames(frames, 480, VIDEO_NOTE_FPS).unwrap();
        assert_eq!(note.frame_count(), 100_000);
        assert!(note.duration_millis() > 60_000);
        let parsed = VideoNote::from_bytes(&note.to_bytes()).unwrap();
        assert_eq!(parsed.frame_count(), 100_000);
    }

    #[test]
    fn player_state_play_pause_and_advance() {
        // Record a 5-frame note from the test camera, then drive
        // it through the player state machine.
        let camera = TestCamera::new(320, 240);
        let mut recorder = VideoNoteRecorder::new(Box::new(camera)).unwrap();
        for _ in 0..5 {
            assert!(recorder.record_frame().unwrap());
        }
        let note = recorder.finish().unwrap();
        assert_eq!(note.frame_count(), 5);
        let mut state = VideoNotePlayerState::from_note(note);
        assert_eq!(state.frame_count(), 5);
        assert_eq!(state.fps(), VIDEO_NOTE_FPS);
        assert!(!state.is_playing());
        assert_eq!(state.decoded(), 0);
        assert_eq!(state.progress(), 0.0);
        // Paused: advance decodes nothing and consumes nothing.
        assert!(state.advance().unwrap().is_none());
        assert_eq!(state.decoded(), 0);
        assert_eq!(state.progress(), 0.0);
        // Play: the first advance hands out the keyframe picture.
        state.play();
        assert!(state.is_playing());
        let first = state.advance().unwrap().expect("keyframe decodes");
        assert_eq!((first.width, first.height), (240, 240));
        assert_eq!(state.decoded(), 1);
        assert!(state.progress() > 0.0 && state.progress() < 1.0);
        // Pause mid-note: advance stalls without consuming.
        state.pause();
        assert!(!state.is_playing());
        assert!(state.advance().unwrap().is_none());
        assert_eq!(state.decoded(), 1);
        // Toggle resumes from the same spot.
        assert!(state.toggle());
        assert!(state.is_playing());
        // Drain to the end: playing stops by itself and progress
        // reaches 1.0. (Some encoded frames may be invisible
        // reference updates, so the picture count is at most the
        // frame count, never more.)
        let mut pictures = state.decoded();
        while state.advance().unwrap().is_some() {
            pictures += 1;
        }
        assert!(!state.is_playing());
        assert_eq!(state.progress(), 1.0);
        assert_eq!(state.decoded(), pictures);
        assert!((1..=5).contains(&pictures));
        // Restart rewinds to the first frame, paused.
        state.restart();
        assert!(!state.is_playing());
        assert_eq!(state.decoded(), 0);
        assert_eq!(state.progress(), 0.0);
        state.play();
        let again = state.advance().unwrap().expect("keyframe decodes again");
        assert_eq!((again.width, again.height), (240, 240));
        // Bytes that are not a video note never build a state.
        assert!(VideoNotePlayerState::from_bytes(b"garbage").is_err());
        assert!(VideoNotePlayerState::from_bytes(&[]).is_err());
    }
}
