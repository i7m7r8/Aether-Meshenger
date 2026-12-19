//! Video configuration and frames.
//!
//! Video quality presets go up to 4K (3840x2160) at 60 fps. That is a
//! *configuration* limit: the actual capture resolution depends on
//! the device camera / screen and its hardware encoder. A phone that
//! can only capture 1080p will negotiate down — the app never claims
//! a 4K frame it did not capture.
//!
//! `TestPatternSource` is a deterministic in-memory frame source
//! for tests and pipeline checks. It is not a capture device: it
//! synthesises I420 frames from a moving gradient, so tests can
//! verify size, format and frame-to-frame change without hardware.

use serde::{Deserialize, Serialize};

/// Video quality preset.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VideoQuality {
    /// 1280x720 @ 30 fps.
    P720,
    /// 1920x1080 @ 30 fps.
    P1080,
    /// 3840x2160 @ 30 fps.
    P4k30,
    /// 3840x2160 @ 60 fps.
    P4k60,
}

impl VideoQuality {
    /// (width, height, fps) for this preset.
    #[must_use]
    pub fn dimensions(&self) -> (u32, u32, u32) {
        match self {
            Self::P720 => (1280, 720, 30),
            Self::P1080 => (1920, 1080, 30),
            Self::P4k30 => (3840, 2160, 30),
            Self::P4k60 => (3840, 2160, 60),
        }
    }

    /// Parse from a settings string ("720p", "1080p", "4k", "4k60").
    /// Unknown values fall back to 1080p instead of failing.
    #[must_use]
    pub fn from_settings(value: &str) -> Self {
        match value {
            "720p" => Self::P720,
            "4k" => Self::P4k30,
            "4k60" => Self::P4k60,
            _ => Self::P1080,
        }
    }
}

/// Video configuration for a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VideoConfig {
    /// Quality preset.
    pub quality: VideoQuality,
    /// Maximum bitrate in kbps (0 = codec default).
    pub max_bitrate_kbps: u32,
    /// Whether simulcast (multiple quality layers) is enabled.
    /// v1: configured but not yet negotiated — see README.
    pub simulcast: bool,
    /// Capture width in pixels actually requested from the
    /// camera / screen encoder. Defaults to the quality preset's
    /// width; a device-capped tier (see `video_send`) may narrow
    /// it below the preset, so capture is never asked for a size
    /// the encoder cannot do.
    pub capture_width: u32,
    /// Capture height in pixels actually requested.
    pub capture_height: u32,
    /// Capture frame rate actually requested.
    pub capture_fps: u32,
}

impl Default for VideoConfig {
    fn default() -> Self {
        Self::new(VideoQuality::P1080)
    }
}

impl VideoConfig {
    /// Create a config for a quality preset.
    #[must_use]
    pub fn new(quality: VideoQuality) -> Self {
        let max_bitrate_kbps = match quality {
            VideoQuality::P720 => 2500,
            VideoQuality::P1080 => 8000,
            VideoQuality::P4k30 => 25000,
            VideoQuality::P4k60 => 50000,
        };
        let (width, height, fps) = quality.dimensions();
        Self {
            quality,
            max_bitrate_kbps,
            simulcast: false,
            capture_width: width,
            capture_height: height,
            capture_fps: fps,
        }
    }

    /// Create a config with explicit capture dimensions, for a
    /// device-capped tier whose size is not a named preset (for
    /// example a device whose maximum is below 720p). `quality`
    /// is the nearest named preset, for display only; the
    /// capture itself uses `width` / `height` / `fps`.
    #[must_use]
    pub fn with_dimensions(
        quality: VideoQuality,
        width: u32,
        height: u32,
        fps: u32,
        max_bitrate_kbps: u32,
    ) -> Self {
        Self {
            quality,
            max_bitrate_kbps,
            simulcast: false,
            capture_width: width,
            capture_height: height,
            capture_fps: fps,
        }
    }

    /// (width, height, fps) actually requested from the capture
    /// source and the encoder: the resolved tier, not just the
    /// named preset.
    #[must_use]
    pub fn capture_dimensions(&self) -> (u32, u32, u32) {
        (self.capture_width, self.capture_height, self.capture_fps)
    }
}

/// A single video frame (raw, uncompressed).
#[derive(Clone, Debug)]
pub struct VideoFrame {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Pixel format, for example "I420" or "RGBA".
    pub format: String,
    /// Raw frame bytes.
    pub data: Vec<u8>,
}

impl VideoFrame {
    /// Byte length of an I420 frame of this size: Y plane plus
    /// quarter-size U and V planes (chroma planes round up for odd
    /// dimensions).
    #[must_use]
    pub fn i420_len(width: u32, height: u32) -> usize {
        let w = usize::try_from(width).unwrap_or(usize::MAX);
        let h = usize::try_from(height).unwrap_or(usize::MAX);
        let y = w.saturating_mul(h);
        let uv = usize::try_from(width.div_ceil(2))
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::try_from(height.div_ceil(2)).unwrap_or(usize::MAX));
        y.saturating_add(uv.saturating_mul(2))
    }
}

/// One YUV 4:2:0 plane: its bytes, its row stride in bytes, and
/// its pixel stride (1 for the luma plane and for tightly-packed
/// chroma planes, sometimes 2 when the U/V planes are
/// interleaved).
#[derive(Clone, Copy, Debug)]
pub struct YuvPlane<'a> {
    /// Plane bytes.
    pub data: &'a [u8],
    /// Row stride in bytes.
    pub row_stride: usize,
    /// Pixel stride in bytes.
    pub pixel_stride: usize,
}

/// Convert YUV 4:2:0 planar data to RGBA8888 (BT.601 limited
/// range, integer math), as produced by Camera2's `YUV_420_888`
/// images and by `MediaProjection`'s `ImageReader`.
///
/// Returns `None` when a dimension is zero, a stride is zero,
/// or a plane is too short for the pixels it is asked to provide.
#[must_use]
#[expect(clippy::many_single_char_names)]
// Single letters are the standard YUV notation (`y`, `u`, `v`
// planes; `c`, `d`, `e` chroma terms; `r`, `g`, `b` outputs);
// longer names would make the BT.601 formula harder to read.
pub fn yuv420_to_rgba(
    y: YuvPlane<'_>,
    u: YuvPlane<'_>,
    v: YuvPlane<'_>,
    width: usize,
    height: usize,
) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || y.row_stride == 0 || u.row_stride == 0 || v.row_stride == 0 {
        return None;
    }
    let u_pixel_stride = u.pixel_stride.max(1);
    let v_pixel_stride = v.pixel_stride.max(1);
    let rgba_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut rgba = vec![0u8; rgba_len];
    for row in 0..height {
        let uv_row = row / 2;
        for col in 0..width {
            let uv_col = col / 2;
            let y = i32::from(
                *y.data
                    .get(row.saturating_mul(y.row_stride).saturating_add(col))?,
            );
            let u = i32::from(
                *u.data.get(
                    uv_row
                        .saturating_mul(u.row_stride)
                        .saturating_add(uv_col.saturating_mul(u_pixel_stride)),
                )?,
            );
            let v = i32::from(
                *v.data.get(
                    uv_row
                        .saturating_mul(v.row_stride)
                        .saturating_add(uv_col.saturating_mul(v_pixel_stride)),
                )?,
            );
            // BT.601 limited range, fixed point (x1024).
            let c = y - 16;
            let d = u - 128;
            let e = v - 128;
            let r = (1192 * c + 1634 * e) >> 10;
            let g = (1192 * c - 401 * d - 833 * e) >> 10;
            let b = (1192 * c + 2066 * d) >> 10;
            let out = (row * width + col) * 4;
            // The values are clamped to 0..=255 first, so the
            // conversions below cannot fail.
            rgba[out] = u8::try_from(r.clamp(0, 255)).unwrap_or(0);
            rgba[out + 1] = u8::try_from(g.clamp(0, 255)).unwrap_or(0);
            rgba[out + 2] = u8::try_from(b.clamp(0, 255)).unwrap_or(0);
            rgba[out + 3] = 255;
        }
    }
    Some(rgba)
}

/// Convert RGBA8888 bytes to three separate I420 planes (Y, U,
/// V) — BT.601 limited range, the inverse of
/// [`yuv420_to_rgba`]. Chroma is the average of each 2x2 block,
/// with edge pixels repeated for odd dimensions. Returns `None`
/// when a dimension is zero or the input is too short. This is
/// the shared core behind the packed `rgba_to_i420` in `vp8.rs`
/// (desktop) and [`rgba_to_i420`] (split, for the Android
/// `MediaCodec` encoder, which takes separate planes), so the two
/// paths can never drift apart.
#[must_use]
#[expect(clippy::many_single_char_names)]
// Single letters are the standard YUV notation (`y`, `u`, `v`
// planes; `r`, `g`, `b` inputs); longer names would make the
// BT.601 formula harder to read.
pub(crate) fn rgba_to_i420_planes(
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    let rgba_len = w.checked_mul(h)?.checked_mul(4)?;
    if rgba.len() < rgba_len {
        return None;
    }
    let mut y_plane = vec![0u8; w.saturating_mul(h)];
    for row in 0..h {
        for col in 0..w {
            let px = row.saturating_mul(w).saturating_add(col).saturating_mul(4);
            let r = i32::from(rgba[px]);
            let g = i32::from(rgba[px + 1]);
            let b = i32::from(rgba[px + 2]);
            let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[row.saturating_mul(w).saturating_add(col)] =
                u8::try_from(y.clamp(0, 255)).unwrap_or(0);
        }
    }
    let uv_w = w.div_ceil(2);
    let uv_h = h.div_ceil(2);
    let uv_len = uv_w.saturating_mul(uv_h);
    let mut u_plane = vec![0u8; uv_len];
    let mut v_plane = vec![0u8; uv_len];
    for row in 0..uv_h {
        for col in 0..uv_w {
            // Average the 2x2 source block (edge pixels repeat
            // when the dimension is odd).
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            let mut count = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let sx = (col.saturating_mul(2).saturating_add(dx)).min(w - 1);
                    let sy = (row.saturating_mul(2).saturating_add(dy)).min(h - 1);
                    let px = sy.saturating_mul(w).saturating_add(sx).saturating_mul(4);
                    r_sum += i32::from(rgba[px]);
                    g_sum += i32::from(rgba[px + 1]);
                    b_sum += i32::from(rgba[px + 2]);
                    count += 1;
                }
            }
            let r = r_sum / count;
            let g = g_sum / count;
            let b = b_sum / count;
            let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            let idx = row.saturating_mul(uv_w).saturating_add(col);
            u_plane[idx] = u8::try_from(u.clamp(0, 255)).unwrap_or(0);
            v_plane[idx] = u8::try_from(v.clamp(0, 255)).unwrap_or(0);
        }
    }
    Some((y_plane, u_plane, v_plane))
}

/// Convert an RGBA [`VideoFrame`] to three separate I420 planes
/// (Y, U, V), for encoders that take separate planes (the
/// Android `MediaCodec` VP8 encoder). Returns `None` when the
/// frame is not RGBA, a dimension is zero, or the data is too
/// short — an I420 frame passed in by mistake is rejected, not
/// silently misread as RGBA.
#[must_use]
pub fn rgba_to_i420(frame: &VideoFrame) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    if frame.format != "RGBA" {
        return None;
    }
    rgba_to_i420_planes(&frame.data, frame.width, frame.height)
}

/// Convert one I420 frame to RGBA8888, for the UI: remote video
/// arrives as I420 (see `vp8::Vp8Decoder`) and the UI's image
/// path takes RGBA PNGs. Returns `None` when the frame is not
/// I420 or its data is not exactly one packed I420 frame.
#[must_use]
pub fn i420_to_rgba_frame(frame: &VideoFrame) -> Option<VideoFrame> {
    if frame.format != "I420" {
        return None;
    }
    let w = usize::try_from(frame.width).ok()?;
    let h = usize::try_from(frame.height).ok()?;
    if frame.data.len() != VideoFrame::i420_len(frame.width, frame.height) {
        return None;
    }
    let y_len = w.saturating_mul(h);
    let uv_w = w.div_ceil(2);
    let uv_h = h.div_ceil(2);
    let uv_len = uv_w.saturating_mul(uv_h);
    let rgba = yuv420_to_rgba(
        YuvPlane {
            data: &frame.data[..y_len],
            row_stride: w,
            pixel_stride: 1,
        },
        YuvPlane {
            data: &frame.data[y_len..y_len.saturating_add(uv_len)],
            row_stride: uv_w,
            pixel_stride: 1,
        },
        YuvPlane {
            data: &frame.data[y_len.saturating_add(uv_len)..],
            row_stride: uv_w,
            pixel_stride: 1,
        },
        w,
        h,
    )?;
    Some(VideoFrame {
        width: frame.width,
        height: frame.height,
        format: "RGBA".to_string(),
        data: rgba,
    })
}

/// Scale an RGBA frame down to fit inside `max_width` x
/// `max_height`, preserving aspect ratio (nearest neighbour).
/// Frames that already fit — or are not RGBA — are returned
/// unchanged (a clone), never upscaled and never reinterpreted.
///
/// Used for the local preview PNG (a 1080p frame is far bigger
/// than the self-view needs) and to keep screen-share frames
/// inside the call's tier: a 4K display must not ask the
/// encoder for 4K.
#[must_use]
pub fn scale_rgba_to_fit(frame: &VideoFrame, max_width: u32, max_height: u32) -> VideoFrame {
    if frame.format != "RGBA" || frame.width == 0 || frame.height == 0 {
        return frame.clone();
    }
    if frame.width <= max_width && frame.height <= max_height {
        return frame.clone();
    }
    let w = usize::try_from(frame.width).unwrap_or(0);
    let h = usize::try_from(frame.height).unwrap_or(0);
    if frame.data.len() != w.saturating_mul(h).saturating_mul(4) {
        return frame.clone();
    }
    // Fit inside the box: the limiting dimension decides the
    // scale, computed in integers (no float rounding drift).
    let max_w = usize::try_from(max_width).unwrap_or(0).max(1);
    let max_h = usize::try_from(max_height).unwrap_or(0).max(1);
    let (new_w, new_h) = if w.saturating_mul(max_h) <= h.saturating_mul(max_w) {
        // Height is the limiting dimension.
        let new_h = max_h;
        let new_w = (w.saturating_mul(max_h) / h).max(1);
        (new_w, new_h)
    } else {
        let new_w = max_w;
        let new_h = (h.saturating_mul(max_w) / w).max(1);
        (new_w, new_h)
    };
    let mut data = vec![0u8; new_w.saturating_mul(new_h).saturating_mul(4)];
    for row in 0..new_h {
        let src_row = row.saturating_mul(h) / new_h;
        for col in 0..new_w {
            let src_col = col.saturating_mul(w) / new_w;
            let src = (src_row.saturating_mul(w).saturating_add(src_col)).saturating_mul(4);
            let dst = (row.saturating_mul(new_w).saturating_add(col)).saturating_mul(4);
            data[dst..dst.saturating_add(4)]
                .copy_from_slice(&frame.data[src..src.saturating_add(4)]);
        }
    }
    VideoFrame {
        width: u32::try_from(new_w).unwrap_or(0),
        height: u32::try_from(new_h).unwrap_or(0),
        format: "RGBA".to_string(),
        data,
    }
}

/// Deterministic in-memory I420 frame source for tests.
///
/// Each frame is a moving gradient: the luma plane varies with x,
/// y and the frame counter, and the chroma planes vary with x/y
/// and the counter at half resolution. Two sources with the same
/// size produce identical frame sequences, and successive frames
/// always differ. This is a test source, not a capture device.
#[derive(Clone, Debug)]
pub struct TestPatternSource {
    width: u32,
    height: u32,
    frame_index: u64,
}

impl TestPatternSource {
    /// Create a source producing `width` x `height` I420 frames.
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            frame_index: 0,
        }
    }

    /// Frame width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Frame height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// How many frames have been produced so far.
    #[must_use]
    pub fn frame_index(&self) -> u64 {
        self.frame_index
    }

    /// Produce the next I420 frame.
    #[must_use]
    pub fn next_frame(&mut self) -> VideoFrame {
        let width = self.width;
        let height = self.height;
        let w = usize::try_from(width).unwrap_or(0);
        let h = usize::try_from(height).unwrap_or(0);
        let mut data = vec![0u8; VideoFrame::i420_len(width, height)];
        let y_len = w.saturating_mul(h);
        let uv_w = usize::try_from(width.div_ceil(2)).unwrap_or(0);
        let uv_h = usize::try_from(height.div_ceil(2)).unwrap_or(0);
        let uv_len = uv_w.saturating_mul(uv_h);
        let step = u64::from(u8::try_from(self.frame_index % 251).unwrap_or(0));
        for y in 0..h {
            for x in 0..w {
                let value = u8::try_from((x as u64 + y as u64 + step) % 256).unwrap_or(0);
                data[y.saturating_mul(w).saturating_add(x)] = value;
            }
        }
        for row in 0..uv_h {
            for col in 0..uv_w {
                let idx = row.saturating_mul(uv_w).saturating_add(col);
                let u = u8::try_from((col as u64 + step * 3) % 256).unwrap_or(0);
                let v = u8::try_from((row as u64 + step * 5) % 256).unwrap_or(0);
                data[y_len.saturating_add(idx)] = u;
                data[y_len.saturating_add(uv_len).saturating_add(idx)] = v;
            }
        }
        self.frame_index += 1;
        VideoFrame {
            width,
            height,
            format: "I420".to_string(),
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_dimensions() {
        assert_eq!(VideoQuality::P4k60.dimensions(), (3840, 2160, 60));
        assert_eq!(VideoQuality::from_settings("4k"), VideoQuality::P4k30);
        assert_eq!(VideoQuality::from_settings("unknown"), VideoQuality::P1080);
    }

    #[test]
    fn video_config_capture_dimensions_follow_quality_and_tier() {
        let config = VideoConfig::new(VideoQuality::P4k60);
        assert_eq!(config.capture_dimensions(), (3840, 2160, 60));
        assert_eq!(config.max_bitrate_kbps, 50_000);
        let capped = VideoConfig::with_dimensions(VideoQuality::P720, 640, 480, 15, 1500);
        assert_eq!(capped.capture_dimensions(), (640, 480, 15));
        assert_eq!(capped.max_bitrate_kbps, 1500);
        // The display quality is the nearest preset; capture
        // still uses the explicit dimensions.
        assert_eq!(capped.quality, VideoQuality::P720);
    }

    #[test]
    fn test_pattern_frame_size_and_format() {
        let mut source = TestPatternSource::new(320, 240);
        let frame = source.next_frame();
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 240);
        assert_eq!(frame.format, "I420");
        assert_eq!(frame.data.len(), 320 * 240 * 3 / 2);
        assert_eq!(frame.data.len(), VideoFrame::i420_len(320, 240));
    }

    #[test]
    fn test_pattern_frames_differ() {
        let mut source = TestPatternSource::new(64, 48);
        let first = source.next_frame();
        let second = source.next_frame();
        assert_ne!(first.data, second.data);
        assert_eq!(source.frame_index(), 2);
    }

    #[test]
    fn test_pattern_is_deterministic() {
        let mut a = TestPatternSource::new(32, 24);
        let mut b = TestPatternSource::new(32, 24);
        assert_eq!(a.next_frame().data, b.next_frame().data);
        assert_eq!(a.next_frame().data, b.next_frame().data);
    }

    #[test]
    fn test_pattern_odd_dimensions() {
        let mut source = TestPatternSource::new(7, 5);
        let frame = source.next_frame();
        assert_eq!(frame.data.len(), VideoFrame::i420_len(7, 5));
        assert_eq!(frame.data.len(), 7 * 5 + 4 * 3 * 2);
    }

    #[test]
    fn yuv420_to_rgba_black_and_white() {
        // BT.601 limited range: Y=16, U=V=128 is black; Y=235 is
        // white. 2x2 frame, chroma planes 1x1.
        let y = YuvPlane {
            data: &[16; 4],
            row_stride: 2,
            pixel_stride: 1,
        };
        let u = YuvPlane {
            data: &[128],
            row_stride: 1,
            pixel_stride: 1,
        };
        let v = YuvPlane {
            data: &[128],
            row_stride: 1,
            pixel_stride: 1,
        };
        let black = yuv420_to_rgba(y, u, v, 2, 2).unwrap();
        assert_eq!(
            black,
            vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255]
        );
        let y = YuvPlane {
            data: &[235; 4],
            row_stride: 2,
            pixel_stride: 1,
        };
        let white = yuv420_to_rgba(y, u, v, 2, 2).unwrap();
        // Y=235 is nominal white; the fixed-point BT.601 math
        // lands on 254 (1192 * 219 >> 10), not 255.
        assert_eq!(
            white,
            vec![
                254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255
            ]
        );
        // Strides larger than the width are honoured (padding
        // bytes are skipped, not read as pixels).
        let y = YuvPlane {
            data: &[16, 16, 0, 0, 16, 16, 0, 0],
            row_stride: 4,
            pixel_stride: 1,
        };
        let u = YuvPlane {
            data: &[128, 0],
            row_stride: 2,
            pixel_stride: 1,
        };
        let v = YuvPlane {
            data: &[128, 0],
            row_stride: 2,
            pixel_stride: 1,
        };
        let padded = yuv420_to_rgba(y, u, v, 2, 2).unwrap();
        assert_eq!(padded, black);
        // Short planes and zero dimensions are rejected, never
        // read out of bounds.
        let y = YuvPlane {
            data: &[16; 2],
            row_stride: 2,
            pixel_stride: 1,
        };
        assert!(yuv420_to_rgba(y, u, v, 2, 2).is_none());
        assert!(yuv420_to_rgba(y, u, v, 0, 2).is_none());
    }

    #[test]
    fn i420_to_rgba_frame_round_trips_white_and_black() {
        // 2x2 I420: Y plane 4 bytes, U and V 1 byte each.
        let white = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![235, 235, 235, 235, 128, 128],
        };
        let rgba = i420_to_rgba_frame(&white).unwrap();
        assert_eq!(rgba.format, "RGBA");
        assert_eq!(rgba.width, 2);
        assert_eq!(rgba.height, 2);
        assert_eq!(
            rgba.data,
            vec![
                254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255
            ]
        );
        // Non-I420 frames and truncated data are rejected.
        let rgba_frame = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![0; 16],
        };
        assert!(i420_to_rgba_frame(&rgba_frame).is_none());
        let short = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![235; 5],
        };
        assert!(i420_to_rgba_frame(&short).is_none());
    }

    #[test]
    fn rgba_to_i420_split_planes_are_correct() {
        // 2x2 black RGBA: Y=16, U=V=128 (BT.601 limited range).
        let black = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255],
        };
        let (y, u, v) = rgba_to_i420(&black).unwrap();
        assert_eq!(y, vec![16; 4]);
        assert_eq!(u, vec![128]);
        assert_eq!(v, vec![128]);
        // White: Y=235.
        let white = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![
                255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
            ],
        };
        let (y, u, v) = rgba_to_i420(&white).unwrap();
        assert_eq!(y, vec![235; 4]);
        assert_eq!(u, vec![128]);
        assert_eq!(v, vec![128]);
        // Split planes round-trip back to the same RGBA through
        // yuv420_to_rgba.
        let rgba = yuv420_to_rgba(
            YuvPlane {
                data: &y,
                row_stride: 2,
                pixel_stride: 1,
            },
            YuvPlane {
                data: &u,
                row_stride: 1,
                pixel_stride: 1,
            },
            YuvPlane {
                data: &v,
                row_stride: 1,
                pixel_stride: 1,
            },
            2,
            2,
        )
        .unwrap();
        assert_eq!(
            rgba,
            vec![
                254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255, 254, 254, 254, 255
            ]
        );
        // Odd dimensions round the chroma planes up (3x3 -> 2x2
        // chroma, 4 bytes each).
        let odd = VideoFrame {
            width: 3,
            height: 3,
            format: "RGBA".to_string(),
            data: vec![0; 3 * 3 * 4],
        };
        let (y, u, v) = rgba_to_i420(&odd).unwrap();
        assert_eq!(y.len(), 9);
        assert_eq!(u.len(), 4);
        assert_eq!(v.len(), 4);
        // An I420 frame is rejected, never misread as RGBA; so
        // are short data and zero dimensions.
        let i420 = VideoFrame {
            width: 2,
            height: 2,
            format: "I420".to_string(),
            data: vec![16, 16, 16, 16, 128, 128],
        };
        assert!(rgba_to_i420(&i420).is_none());
        let short = VideoFrame {
            width: 2,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![0; 15],
        };
        assert!(rgba_to_i420(&short).is_none());
        let zero = VideoFrame {
            width: 0,
            height: 2,
            format: "RGBA".to_string(),
            data: vec![],
        };
        assert!(rgba_to_i420(&zero).is_none());
    }

    #[test]
    fn scale_rgba_to_fit_downscales_and_preserves_aspect() {
        // 4x2 RGBA: left half red, right half green.
        let mut data = vec![0u8; 4 * 2 * 4];
        for row in 0..2 {
            for col in 0..4 {
                let at = (row * 4 + col) * 4;
                if col < 2 {
                    data[at..at + 4].copy_from_slice(&[255, 0, 0, 255]);
                } else {
                    data[at..at + 4].copy_from_slice(&[0, 255, 0, 255]);
                }
            }
        }
        let frame = VideoFrame {
            width: 4,
            height: 2,
            format: "RGBA".to_string(),
            data,
        };
        // Fit in a 2x2 box: width limits, so 2x1.
        let scaled = scale_rgba_to_fit(&frame, 2, 2);
        assert_eq!(scaled.width, 2);
        assert_eq!(scaled.height, 1);
        // Nearest neighbour picks the top-left pixels: red,
        // then green.
        assert_eq!(scaled.data, vec![255, 0, 0, 255, 0, 255, 0, 255]);
        // Fit in a 4x1 box: height limits, so 2x1 as well.
        let scaled = scale_rgba_to_fit(&frame, 4, 1);
        assert_eq!((scaled.width, scaled.height), (2, 1));
        // A frame that already fits is returned unchanged and
        // is never upscaled.
        let same = scale_rgba_to_fit(&frame, 1920, 1080);
        assert_eq!((same.width, same.height), (4, 2));
        assert_eq!(same.data, frame.data);
        // Non-RGBA frames are left alone, never reinterpreted.
        let i420 = VideoFrame {
            width: 4,
            height: 2,
            format: "I420".to_string(),
            data: vec![0; 12],
        };
        assert_eq!(scale_rgba_to_fit(&i420, 2, 2).format, "I420");
    }
}
