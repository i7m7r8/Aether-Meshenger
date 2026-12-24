//! Signal-style media send quality (Settings -> Data &
//! storage -> Media quality): Standard / High / Original.
//!
//! Signal compresses sent photos (and videos) to the chosen
//! quality so a 50 MP camera photo does not burn the
//! recipient's data and storage. Aether does the same for
//! still images on the chat send path: decode, apply the
//! EXIF orientation (the metadata stripper deliberately
//! keeps that one tag, and re-encoding drops it, so the
//! pixels themselves must be rotated or the photo would
//! arrive sideways), downscale to the quality's longest
//! edge, and re-encode (JPEG, or PNG when the image has
//! real alpha). The re-encode is only used when it is
//! actually smaller than what would have been sent —
//! quality settings must never grow a file.
//!
//! Video follows the same setting on Android, where the
//! hardware `MediaCodec` transcoder
//! (`android/java/org/aether/VideoTranscoder.java`, called
//! through `android::transcode_video_file`) re-encodes to
//! H.264/AAC MP4: Standard fits a 1280x720 box at 30 fps,
//! High a 1920x1080 box at 60 fps, rotation baked into the
//! pixels. This module owns the pure decision
//! ([`plan_video_transcode`]): transcode only when the
//! source actually exceeds the quality's box, frame rate
//! or bitrate, never upscale, and the caller keeps the
//! output only when it is smaller than the original —
//! quality must never grow a file. Desktop has no file
//! transcoder, so videos go as picked there; Original is
//! always the exact file. The Settings note says exactly
//! that.
//!
//! Honest limits: animated images (GIF, animated WebP) are
//! never touched (a still re-encode would kill the
//! animation) and undecodable bytes pass through unchanged
//! (the send itself is the error surface, not this). HDR
//! (PQ/HLG) video is not transcoded — an SDR surface
//! re-encode would wash it out — and neither is video
//! whose audio shape the AAC stage cannot carry without
//! downmix/resample (over 2 channels or 48 kHz); both go
//! as picked, like Original.

use std::io::Cursor;

/// The user's chosen send quality. `Original` is the
/// unlimited escape hatch: bytes go exactly as picked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MediaSendQuality {
    /// Signal's default: longest edge 2048 px, JPEG q80.
    #[default]
    Standard,
    /// Longest edge 4096 px, JPEG q90.
    High,
    /// No resize, no re-encode.
    Original,
}

impl MediaSendQuality {
    /// Parse the persisted settings string; anything
    /// unknown falls back to Standard (Signal's default),
    /// never to a wild value.
    pub fn from_settings(value: &str) -> Self {
        match value {
            "high" => Self::High,
            "original" => Self::Original,
            _ => Self::Standard,
        }
    }

    /// The persisted settings string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::High => "high",
            Self::Original => "original",
        }
    }

    /// Longest-edge cap in pixels (`None` = uncapped).
    fn max_edge(self) -> Option<u32> {
        match self {
            Self::Standard => Some(2048),
            Self::High => Some(4096),
            Self::Original => None,
        }
    }

    /// JPEG encoder quality.
    fn jpeg_quality(self) -> u8 {
        match self {
            Self::High => 90,
            _ => 80,
        }
    }

    /// Video bounding box `(width, height)` in display
    /// orientation (`None` = uncapped). Standard is 720p,
    /// High is 1080p, like Signal's video send quality.
    fn video_box(self) -> Option<(u32, u32)> {
        match self {
            Self::Standard => Some((1280, 720)),
            Self::High => Some((1920, 1080)),
            Self::Original => None,
        }
    }

    /// Video frame-rate cap.
    fn video_fps_cap(self) -> u32 {
        match self {
            Self::High => 60,
            _ => 30,
        }
    }

    /// AAC bitrate for transcoded video audio.
    fn video_audio_bitrate_bps(self) -> u32 {
        match self {
            Self::High => 160_000,
            _ => 128_000,
        }
    }
}

/// What the platform probe measured about a picked video
/// file (Android `MediaExtractor` via
/// `android::probe_video_file`). Unknown values are 0;
/// width/height are coded dimensions, `rotation` is the
/// display rotation metadata (0/90/180/270).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VideoProbe {
    /// Coded width in pixels.
    pub width: u32,
    /// Coded height in pixels.
    pub height: u32,
    /// Display rotation in degrees (0/90/180/270).
    pub rotation: u32,
    /// Duration in microseconds (0 = unknown).
    pub duration_us: u64,
    /// Container/video bitrate in bits per second
    /// (0 = unknown; the caller may estimate from file
    /// size and duration).
    pub bitrate_bps: u64,
    /// Frame rate times 1000 (0 = unknown).
    pub fps_milli: u32,
    /// Whether an audio track exists.
    pub has_audio: bool,
    /// Audio channel count (0 = unknown/no audio).
    pub audio_channels: u32,
    /// Audio sample rate in Hz (0 = unknown/no audio).
    pub audio_sample_rate: u32,
    /// Audio bitrate in bits per second (0 = unknown).
    pub audio_bitrate_bps: u64,
    /// PQ/HLG HDR transfer: never transcoded (see module
    /// docs).
    pub hdr: bool,
}

impl VideoProbe {
    /// Display dimensions: coded size with rotation applied.
    pub fn display_dimensions(self) -> (u32, u32) {
        if self.rotation == 90 || self.rotation == 270 {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }
}

/// A decided video transcode: display dimensions to encode
/// at (even, aspect preserved, never upscaled), the frame
/// rate cap, and target bitrates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoTranscodePlan {
    /// Output display width in pixels (even).
    pub width: u32,
    /// Output display height in pixels (even).
    pub height: u32,
    /// Frame-rate cap for the encoder and frame dropping.
    pub fps: u32,
    /// H.264 target bitrate in bits per second.
    pub video_bitrate_bps: u32,
    /// AAC target bitrate in bits per second.
    pub audio_bitrate_bps: u32,
}

/// Decide whether (and how) to transcode a probed video at
/// the chosen send quality. `None` means send as picked:
/// Original quality, HDR, an audio shape the AAC stage
/// cannot carry faithfully, degenerate dimensions, or a
/// source already inside the quality's box/frame-rate/
/// bitrate (re-encoding it could only lose quality or
/// grow the file). The caller still verifies the output
/// is smaller before using it.
pub fn plan_video_transcode(
    probe: &VideoProbe,
    quality: MediaSendQuality,
) -> Option<VideoTranscodePlan> {
    let (box_width, box_height) = quality.video_box()?;
    if probe.hdr || probe.width < 2 || probe.height < 2 {
        return None;
    }
    if probe.has_audio
        && (probe.audio_channels == 0
            || probe.audio_channels > 2
            || probe.audio_sample_rate < 8_000
            || probe.audio_sample_rate > 48_000)
    {
        return None;
    }
    let (display_width, display_height) = probe.display_dimensions();
    // Fit the display size into the box, aspect preserved,
    // never upscale; H.264 needs even dimensions.
    let scale = f64::min(
        f64::from(box_width) / f64::from(display_width),
        f64::from(box_height) / f64::from(display_height),
    )
    .min(1.0);
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    // scale <= 1 and dimensions are u32, so the product fits
    // and is non-negative; the floor keeps us inside the box.
    let width = ((f64::from(display_width) * scale).floor() as u32) & !1;
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let height = ((f64::from(display_height) * scale).floor() as u32) & !1;
    if width < 2 || height < 2 {
        return None;
    }
    let fps_cap = quality.video_fps_cap();
    let fps = if probe.fps_milli > 0 {
        (probe.fps_milli / 1000).clamp(1, fps_cap)
    } else {
        fps_cap
    };
    // Target bitrate from output pixels and frame rate
    // (~0.09 bits/pixel/frame Standard, ~0.11 High, the
    // range Signal/WhatsApp-class encoders land in),
    // clamped so tiny videos still get a sane floor and
    // 1080p60 stays at the 8 Mbps ceiling.
    let bits_per_pixel_milli: u64 = match quality {
        MediaSendQuality::High => 110,
        _ => 90,
    };
    let target = (u64::from(width) * u64::from(height) * u64::from(fps) * bits_per_pixel_milli
        / 1000)
        .clamp(400_000, 8_000_000);
    let video_bitrate_bps = u32::try_from(target).unwrap_or(8_000_000);
    let exceeds_box = display_width > box_width || display_height > box_height;
    let exceeds_fps = probe.fps_milli > fps_cap * 1000;
    // Re-encode at the same size only when the source
    // bitrate is measurably above target (25% headroom, so
    // an already-tight file is not churned); unknown
    // bitrate never justifies a same-size re-encode.
    let exceeds_bitrate = probe.bitrate_bps > target + target / 4;
    if !exceeds_box && !exceeds_fps && !exceeds_bitrate {
        return None;
    }
    Some(VideoTranscodePlan {
        width,
        height,
        fps,
        video_bitrate_bps,
        audio_bitrate_bps: quality.video_audio_bitrate_bps(),
    })
}

/// Plan for a user-requested trim: quality plan when the
/// source exceeds it, otherwise a faithful re-encode at the
/// source display size/rate (trimming cannot be done by
/// copying bytes — the cut points are not keyframes in
/// general). `None` for HDR / unfaithful audio / degenerate
/// dimensions; the caller then refuses the trimmed post
/// honestly instead of posting the whole video.
pub fn plan_video_trim_transcode(
    probe: &VideoProbe,
    quality: MediaSendQuality,
) -> Option<VideoTranscodePlan> {
    if let Some(plan) = plan_video_transcode(probe, quality) {
        return Some(plan);
    }
    if probe.hdr || probe.width < 2 || probe.height < 2 {
        return None;
    }
    if probe.has_audio
        && (probe.audio_channels == 0
            || probe.audio_channels > 2
            || probe.audio_sample_rate < 8_000
            || probe.audio_sample_rate > 48_000)
    {
        return None;
    }
    let (display_width, display_height) = probe.display_dimensions();
    let width = display_width & !1;
    let height = display_height & !1;
    if width < 2 || height < 2 {
        return None;
    }
    let fps = if probe.fps_milli > 0 {
        (probe.fps_milli / 1000).clamp(1, 240)
    } else {
        30
    };
    let estimated = u64::from(width) * u64::from(height) * u64::from(fps) * 110 / 1000;
    let target = if probe.bitrate_bps > 0 {
        probe.bitrate_bps.clamp(400_000, 50_000_000)
    } else {
        estimated.clamp(400_000, 50_000_000)
    };
    Some(VideoTranscodePlan {
        width,
        height,
        fps,
        video_bitrate_bps: u32::try_from(target).unwrap_or(50_000_000),
        audio_bitrate_bps: if probe.audio_bitrate_bps > 0 {
            u32::try_from(probe.audio_bitrate_bps.clamp(64_000, 320_000)).unwrap_or(160_000)
        } else {
            160_000
        },
    })
}

/// EXIF orientation (1..=8) from a JPEG's APP1 segment, if
/// present and parseable. Minimal TIFF walk: both byte
/// orders, IFD0 only, tag 0x0112. Anything malformed is
/// `None` (treat as upright) — orientation is a display
/// hint, never a reason to refuse a send.
// slice13: pub(crate) for avatar EXIF handling.
pub(crate) fn jpeg_exif_orientation(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 4 <= bytes.len() {
        if bytes[pos] != 0xFF {
            return None;
        }
        let marker = bytes[pos + 1];
        if marker == 0xDA || marker == 0xD9 {
            return None; // start of scan / end of image
        }
        let len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
        if len < 2 || pos + 2 + len > bytes.len() {
            return None;
        }
        let segment = &bytes[pos + 4..pos + 2 + len];
        if marker == 0xE1 && segment.starts_with(b"Exif\0\0") {
            return tiff_orientation(&segment[6..]);
        }
        pos += 2 + len;
    }
    None
}

fn tiff_orientation(tiff: &[u8]) -> Option<u16> {
    if tiff.len() < 8 {
        return None;
    }
    let little = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let raw = [tiff.get(at).copied()?, tiff.get(at + 1).copied()?];
        Some(if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let raw = [
            tiff.get(at).copied()?,
            tiff.get(at + 1).copied()?,
            tiff.get(at + 2).copied()?,
            tiff.get(at + 3).copied()?,
        ];
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let entries = usize::from(u16_at(ifd)?);
    for index in 0..entries {
        let entry = ifd + 2 + index * 12;
        if u16_at(entry)? == 0x0112 {
            // SHORT, count 1: value sits in the first two
            // bytes of the 4-byte value field.
            return u16_at(entry + 8);
        }
    }
    None
}

/// Apply an EXIF orientation to decoded pixels.
// slice13: pub(crate) for avatar EXIF handling.
pub(crate) fn apply_orientation(
    image: image::DynamicImage,
    orientation: u16,
) -> image::DynamicImage {
    match orientation {
        2 => image.fliph(),
        3 => image.rotate180(),
        4 => image.flipv(),
        5 => image.rotate90().fliph(),
        6 => image.rotate90(),
        7 => image.rotate270().fliph(),
        8 => image.rotate270(),
        _ => image,
    }
}

/// True when the bytes are an animated image a still
/// re-encode would destroy: GIF (the send path already
/// kinds those separately, but bytes can lie) or animated
/// WebP (`ANIM` chunk in the RIFF container).
fn is_animated(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"GIF8") {
        return true;
    }
    bytes.len() > 16
        && &bytes[0..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
        && bytes.windows(4).take(64).any(|w| w == b"ANIM")
}

/// Transcode a still image to the chosen send quality.
/// Returns the new bytes and the file extension they must
/// travel under, or `None` when the original should be
/// sent as-is: Original quality, animated, undecodable,
/// or the re-encode would not be smaller.
pub fn transcode_image(bytes: &[u8], quality: MediaSendQuality) -> Option<(Vec<u8>, &'static str)> {
    let max_edge = quality.max_edge()?;
    if is_animated(bytes) {
        return None;
    }
    let _permit = crate::acquire_image_decode_permit(bytes);
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    // A decompression bomb must not OOM the send path; the
    // allocation cap is a safety bound, not a size cap on
    // legitimate photos (256 MiB of pixels is ~64 MP RGBA).
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().ok()?;
    let orientation = jpeg_exif_orientation(bytes).unwrap_or(1);
    let decoded = apply_orientation(decoded, orientation);
    let (width, height) = (decoded.width(), decoded.height());
    let longest = width.max(height);
    let scaled = if longest > max_edge {
        // Lanczos3 like Signal's scaler; aspect preserved,
        // never upscaled.
        decoded.resize(max_edge, max_edge, image::imageops::FilterType::Lanczos3)
    } else {
        decoded
    };
    let has_alpha = scaled.color().has_alpha()
        && scaled
            .to_rgba8()
            .pixels()
            .any(|pixel| pixel.0[3] != u8::MAX);
    let mut out = Vec::new();
    let extension = if has_alpha {
        scaled
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .ok()?;
        "png"
    } else {
        let rgb = scaled.to_rgb8();
        let mut encoder =
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality.jpeg_quality());
        encoder
            .encode(
                rgb.as_raw(),
                rgb.width(),
                rgb.height(),
                image::ExtendedColorType::Rgb8,
            )
            .ok()?;
        "jpg"
    };
    // Never grow the file: a small, already-tight image
    // goes as picked.
    if out.len() >= bytes.len() {
        return None;
    }
    Some((out, extension))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_bytes(width: u32, height: u32) -> Vec<u8> {
        // Noisy pixels so the JPEG is not trivially tiny.
        let mut img = image::RgbImage::new(width, height);
        for (x, y, pixel) in img.enumerate_pixels_mut() {
            let v = u8::try_from((x * 37 + y * 91) % 256).unwrap_or(0);
            *pixel = image::Rgb([v, v.wrapping_mul(3), v.wrapping_mul(7)]);
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Jpeg)
            .unwrap();
        out
    }

    #[test]
    fn settings_round_trip_and_fallback() {
        for quality in [
            MediaSendQuality::Standard,
            MediaSendQuality::High,
            MediaSendQuality::Original,
        ] {
            assert_eq!(MediaSendQuality::from_settings(quality.as_str()), quality);
        }
        assert_eq!(
            MediaSendQuality::from_settings("bogus"),
            MediaSendQuality::Standard
        );
        assert_eq!(MediaSendQuality::default(), MediaSendQuality::Standard);
    }

    #[test]
    fn standard_downscales_and_shrinks() {
        let original = jpeg_bytes(3000, 2000);
        let (out, ext) = transcode_image(&original, MediaSendQuality::Standard).unwrap();
        assert_eq!(ext, "jpg");
        assert!(out.len() < original.len());
        let decoded = image::load_from_memory(&out).unwrap();
        assert_eq!(decoded.width(), 2048);
        assert!(decoded.height() <= 2048);
    }

    #[test]
    fn high_keeps_more_than_standard() {
        // Source at JPEG q100 so the High (q90) re-encode
        // is actually smaller: the never-grow rule would
        // otherwise (correctly) return the original as-is
        // and there would be no transcode to measure.
        let mut img = image::RgbImage::new(3000, 2000);
        for (x, y, pixel) in img.enumerate_pixels_mut() {
            let v = u8::try_from((x * 37 + y * 91) % 256).unwrap_or(0);
            *pixel = image::Rgb([v, v.wrapping_mul(3), v.wrapping_mul(7)]);
        }
        let mut original = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut original, 100)
            .encode_image(&img)
            .unwrap();
        let (high, _) = transcode_image(&original, MediaSendQuality::High).unwrap();
        assert!(high.len() < original.len());
        let decoded = image::load_from_memory(&high).unwrap();
        assert_eq!(decoded.width(), 3000);
    }

    #[test]
    fn original_and_animated_and_garbage_pass_through() {
        let original = jpeg_bytes(3000, 2000);
        assert!(transcode_image(&original, MediaSendQuality::Original).is_none());
        assert!(transcode_image(b"GIF89a....", MediaSendQuality::Standard).is_none());
        assert!(transcode_image(b"not an image", MediaSendQuality::Standard).is_none());
        let mut webp = b"RIFF\0\0\0\0WEBPVP8XANIM".to_vec();
        webp.extend_from_slice(&[0; 16]);
        assert!(transcode_image(&webp, MediaSendQuality::Standard).is_none());
    }

    #[test]
    fn alpha_image_stays_png() {
        let mut img = image::RgbaImage::new(2600, 100);
        for pixel in img.pixels_mut() {
            *pixel = image::Rgba([200, 40, 40, 128]);
        }
        let mut original = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut original), image::ImageFormat::Png)
            .unwrap();
        let (out, ext) = transcode_image(&original, MediaSendQuality::Standard).unwrap();
        assert_eq!(ext, "png");
        assert_eq!(image::load_from_memory(&out).unwrap().width(), 2048);
    }

    #[test]
    fn exif_orientation_parsed_and_applied() {
        // Minimal JPEG: SOI + APP1 Exif (little-endian TIFF,
        // one IFD entry: orientation = 6) + EOI.
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let mut segment = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
        segment.extend_from_slice(&1u16.to_le_bytes()); // entries
        segment.extend_from_slice(&0x0112u16.to_le_bytes()); // tag
        segment.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        segment.extend_from_slice(&1u32.to_le_bytes()); // count
        segment.extend_from_slice(&6u16.to_le_bytes()); // value
        segment.extend_from_slice(&[0, 0]);
        segment.extend_from_slice(&[0, 0, 0, 0]); // next IFD
        bytes.extend_from_slice(&u16::try_from(segment.len() + 2).unwrap().to_be_bytes());
        bytes.extend_from_slice(&segment);
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(jpeg_exif_orientation(&bytes), Some(6));
        assert_eq!(jpeg_exif_orientation(b"\xFF\xD8\xFF\xD9"), None);
        let img = image::DynamicImage::ImageRgb8(image::RgbImage::new(4, 2));
        let rotated = apply_orientation(img, 6);
        assert_eq!((rotated.width(), rotated.height()), (2, 4));
    }

    fn probe(width: u32, height: u32) -> VideoProbe {
        VideoProbe {
            width,
            height,
            rotation: 0,
            duration_us: 60_000_000,
            bitrate_bps: 0,
            fps_milli: 30_000,
            has_audio: true,
            audio_channels: 2,
            audio_sample_rate: 48_000,
            audio_bitrate_bps: 128_000,
            hdr: false,
        }
    }

    #[test]
    fn video_standard_fits_720p_box() {
        let plan = plan_video_transcode(&probe(3840, 2160), MediaSendQuality::Standard).unwrap();
        assert_eq!((plan.width, plan.height), (1280, 720));
        assert_eq!(plan.fps, 30);
        assert_eq!(plan.audio_bitrate_bps, 128_000);
        // 1280*720*30*0.09 = 2.49 Mbps.
        assert_eq!(plan.video_bitrate_bps, 2_488_320);
        let plan = plan_video_transcode(&probe(3840, 2160), MediaSendQuality::High).unwrap();
        assert_eq!((plan.width, plan.height), (1920, 1080));
        assert_eq!(plan.audio_bitrate_bps, 160_000);
    }

    #[test]
    fn video_portrait_rotation_uses_display_box() {
        // Coded 2160x3840 with rotation 90 displays as
        // 3840x2160 landscape; coded 3840x2160 rotation 90
        // displays portrait and must fit the box portrait.
        let mut portrait = probe(3840, 2160);
        portrait.rotation = 90;
        assert_eq!(portrait.display_dimensions(), (2160, 3840));
        let plan = plan_video_transcode(&portrait, MediaSendQuality::Standard).unwrap();
        assert_eq!((plan.width, plan.height), (404, 720));
        assert_eq!(plan.width % 2, 0);
    }

    #[test]
    fn video_inside_quality_goes_as_picked() {
        // Already 720p30 with a tight bitrate: no re-encode.
        let mut small = probe(1280, 720);
        small.bitrate_bps = 2_000_000;
        assert!(plan_video_transcode(&small, MediaSendQuality::Standard).is_none());
        // Unknown bitrate never justifies a same-size churn.
        assert!(plan_video_transcode(&probe(1280, 720), MediaSendQuality::Standard).is_none());
        // Original is always the exact file.
        assert!(plan_video_transcode(&probe(3840, 2160), MediaSendQuality::Original).is_none());
    }

    #[test]
    fn video_same_size_high_bitrate_reencodes() {
        let mut fat = probe(1280, 720);
        fat.bitrate_bps = 20_000_000;
        let plan = plan_video_transcode(&fat, MediaSendQuality::Standard).unwrap();
        assert_eq!((plan.width, plan.height), (1280, 720));
        assert!(plan.video_bitrate_bps < 3_000_000);
    }

    #[test]
    fn video_fps_capped_and_never_upscaled() {
        let mut fast = probe(1920, 1080);
        fast.fps_milli = 120_000;
        let plan = plan_video_transcode(&fast, MediaSendQuality::Standard).unwrap();
        assert_eq!(plan.fps, 30);
        let plan = plan_video_transcode(&fast, MediaSendQuality::High).unwrap();
        assert_eq!(plan.fps, 60);
        // Small video over the fps cap transcodes at its own
        // size, never upscaled to the box.
        let mut small_fast = probe(640, 360);
        small_fast.fps_milli = 60_000;
        let plan = plan_video_transcode(&small_fast, MediaSendQuality::Standard).unwrap();
        assert_eq!((plan.width, plan.height), (640, 360));
        assert_eq!(plan.fps, 30);
    }

    #[test]
    fn video_hdr_and_unfaithful_audio_go_as_picked() {
        let mut hdr = probe(3840, 2160);
        hdr.hdr = true;
        assert!(plan_video_transcode(&hdr, MediaSendQuality::Standard).is_none());
        let mut surround = probe(3840, 2160);
        surround.audio_channels = 6;
        assert!(plan_video_transcode(&surround, MediaSendQuality::Standard).is_none());
        let mut hi_res_audio = probe(3840, 2160);
        hi_res_audio.audio_sample_rate = 96_000;
        assert!(plan_video_transcode(&hi_res_audio, MediaSendQuality::Standard).is_none());
        // No audio at all is fine.
        let mut silent = probe(3840, 2160);
        silent.has_audio = false;
        silent.audio_channels = 0;
        silent.audio_sample_rate = 0;
        assert!(plan_video_transcode(&silent, MediaSendQuality::Standard).is_some());
    }
}
