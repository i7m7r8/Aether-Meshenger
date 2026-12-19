//! Live video sending for calls: screen share + camera over one
//! VP8 track, and the 4K quality tiers that drive the encoder.
//!
//! One call has one video track and one video source at a time.
//! The camera and the screen share both feed the same encoder
//! (`vp8::Vp8Encoder`, via the pipeline's `VideoTrackSender`)
//! and the same track; switching source drops the old source
//! and forces a keyframe, so the peer never receives a camera
//! frame and a screen frame interleaved on one stream, and the
//! encoder is never fed a size it was not configured for.
//!
//! Transport note — read this before "fixing" it: live call
//! video travels as VP8 RTP on the WebRTC video track
//! (`webrtc::add_video_track`), not as encrypted `MediaFrame`s.
//! `MediaFrame` (`aether-messaging`) is the file-transfer path:
//! there is no live encrypted-media-frame send path in this
//! tree, and the remote side's `RemoteTrackSink` only carries
//! RTP payloads. So screen share reuses exactly the camera-video
//! path (encode -> VP8 RTP packets -> video track); what
//! distinguishes a screen share from camera video is the
//! [`VideoContent`] carried alongside each frame, and the
//! `CallSignaling::ScreenShare` message that tells the peer
//! which one is live, so its call screen can say "Peer is
//! sharing their screen". If a future round moves live video
//! onto encrypted `MediaFrame`s, the single call site to change
//! is the send step in `pipeline::video_loop`, which already
//! threads [`VideoContent`] through.

use crate::video::{VideoConfig, VideoQuality};

/// What the one live video track is carrying right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoContent {
    /// The camera.
    Camera,
    /// The screen (`MediaProjection` on Android, xcap on desktop).
    Screen,
}

impl VideoContent {
    /// Short label for status text.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Camera => "Camera",
            Self::Screen => "Screen share",
        }
    }

    /// Whether this is a screen share.
    #[must_use]
    pub fn is_screen(self) -> bool {
        matches!(self, Self::Screen)
    }

    /// The in-call indicator text for this source.
    #[must_use]
    pub fn sharing_text(self) -> &'static str {
        match self {
            Self::Camera => "Camera",
            Self::Screen => "Sharing your screen",
        }
    }
}

/// Which video source is live, from the two flags the pipeline
/// already tracks. Screen share wins over camera-off: turning
/// the camera off while sharing must not kill the share, and
/// stopping the share while the camera is off must not silently
/// turn the camera back on.
#[must_use]
pub fn active_video_source(screen_sharing: bool, camera_off: bool) -> Option<VideoContent> {
    if screen_sharing {
        Some(VideoContent::Screen)
    } else if camera_off {
        None
    } else {
        Some(VideoContent::Camera)
    }
}

/// What this build / device can actually do with live video.
/// The tier resolver takes these as inputs so the caps can be
/// probed, faked in tests, and replaced when the Android
/// `MediaCodec` encoder lands, instead of being hard-coded in the
/// resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoCaps {
    /// Whether a VP8 encoder exists in this build.
    pub encoder_supported: bool,
    /// Largest resolution the encoder can do in real time, as
    /// `(width, height)`. `(0, 0)` when there is no encoder.
    pub max_resolution: (u32, u32),
    /// Whether remote VP8 can be decoded into frames for the UI.
    pub decoder_supported: bool,
}

/// The video capabilities of this build.
///
/// - Desktop: the pure-Rust VP8 encoder (`vp8.rs`) exists, so
///   sending works — but it is software, not hardware. Measured
///   release encode speeds in this sandbox (1.5 shared vCPUs,
///   2026-11-30, `vp8-encoder` crate, 30 frames): 720p ≈ 7 fps,
///   1080p ≈ 3 fps, 4K ≈ 0.5–0.7 fps — none of them real-time
///   30 fps on modest hardware. The cap is still 1080p (4K is
///   unusable in software, and a faster desktop can use 1080p),
///   but the call screen must never imply a frame rate the
///   encoder cannot sustain: the encoder sends real frames at
///   the speed it can sustain, never padding or faking. The
///   decoder is the same pure-Rust code, so remote video decodes.
/// - Android: the `MediaCodec` hardware encoder and decoder
///   (`android_vp8.rs`) are probed live — a VP8 encoder is
///   created to prove it exists, and each candidate size is
///   configured, largest first, for the maximum. A device with
///   no VP8 encoder reports no encoder and `(0, 0)`, and the
///   call is audio-only with a local preview.
#[must_use]
pub fn platform_video_caps() -> VideoCaps {
    #[cfg(not(target_os = "android"))]
    {
        VideoCaps {
            encoder_supported: true,
            max_resolution: (1920, 1080),
            decoder_supported: true,
        }
    }
    #[cfg(target_os = "android")]
    {
        use crate::android_vp8::{Vp8Decoder, max_supported_resolution, vp8_encoder_supported};
        let encoder_supported = vp8_encoder_supported();
        VideoCaps {
            encoder_supported,
            max_resolution: if encoder_supported {
                max_supported_resolution()
            } else {
                (0, 0)
            },
            decoder_supported: Vp8Decoder::new().is_ok(),
        }
    }
}

/// One encoder tier: resolution + frame rate + bitrate. The
/// tier is what the encoder is actually configured with —
///
/// 4K is a device/network ceiling, never a promise: the tier is
/// always resolved against what the device reports (see
/// [`resolve_video_tier`]), and the call screen names the tier
/// that is actually running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoTier {
    /// Settings label ("720p", "1080p", "4k", "4k60", or
    /// "device maximum" for a sub-720p fallback tier).
    pub label: &'static str,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Frames per second.
    pub fps: u32,
    /// Target bitrate in bits per second.
    pub bitrate_bps: u32,
}

impl VideoTier {
    /// Whether this tier fits inside `max_resolution`.
    #[must_use]
    pub fn fits_within(self, max_resolution: (u32, u32)) -> bool {
        self.width <= max_resolution.0 && self.height <= max_resolution.1
    }
}

/// The tier for a named quality preset.
///
/// | setting | resolution | fps | bitrate |
/// |---------|------------|-----|---------|
/// | 720p    | 1280x720   | 30  | 2.5 Mbps |
/// | 1080p   | 1920x1080  | 30  | 8 Mbps |
/// | 4k      | 3840x2160  | 30  | 25 Mbps |
/// | 4k60    | 3840x2160  | 60  | 50 Mbps |
///
/// Bitrates match `VideoConfig::new` (kbps there, bps here).
#[must_use]
pub fn tier_for_quality(quality: VideoQuality) -> VideoTier {
    match quality {
        VideoQuality::P720 => VideoTier {
            label: "720p",
            width: 1280,
            height: 720,
            fps: 30,
            bitrate_bps: 2_500_000,
        },
        VideoQuality::P1080 => VideoTier {
            label: "1080p",
            width: 1920,
            height: 1080,
            fps: 30,
            bitrate_bps: 8_000_000,
        },
        VideoQuality::P4k30 => VideoTier {
            label: "4k",
            width: 3840,
            height: 2160,
            fps: 30,
            bitrate_bps: 25_000_000,
        },
        VideoQuality::P4k60 => VideoTier {
            label: "4k60",
            width: 3840,
            height: 2160,
            fps: 60,
            bitrate_bps: 50_000_000,
        },
    }
}

/// A tier the call will actually run at, plus the honest note
/// for the call screen when it is not the tier the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTier {
    /// The tier the encoder will run at.
    pub tier: VideoTier,
    /// Label of the tier the user asked for.
    pub requested_label: &'static str,
    /// Why the running tier differs from the request, if it
    /// does. `None` when the request is honoured exactly.
    pub notice: Option<String>,
}

/// Resolve the requested quality against what the device can
/// actually encode. Never upscales, never claims a tier the
/// device cannot do: the highest tier at or below the request
/// that fits inside `max_resolution` wins, and the fallback is
/// named in [`ResolvedTier::notice`] so the call screen can say
/// e.g. "4K not supported on this device — using 1080p".
///
/// On this desktop build the cap is 1080p because the encoder
/// is pure Rust: it encodes 320x240 at ~150 fps combined
/// encode+decode (see `vp8.rs`), which scales to roughly 720p
/// at full rate and 1080p below it — 4K (27x the pixels of
/// 320x240) is not real-time in software, so a 4k/4k60 request
/// falls back to 1080p here and the notice says so. On Android
/// the hardware `MediaCodec` cap replaces this one, and real 4K
/// becomes possible on devices whose encoder supports it.
///
/// # Errors
///
/// Returns an error when the device has no VP8 encoder at all:
/// the call is then audio-only (the camera still previews
/// locally), and the message is the honest reason to show.
pub fn resolve_video_tier(
    requested: VideoQuality,
    max_resolution: (u32, u32),
    encoder_supported: bool,
) -> Result<ResolvedTier, String> {
    if !encoder_supported {
        return Err(
            "Video sending is not available on this device — the call is audio-only; the camera still previews locally."
                .to_string(),
        );
    }
    let requested_tier = tier_for_quality(requested);
    // (0, 0) means the device did not report a maximum: do not
    // assume 4K, assume the safe middle instead.
    if max_resolution == (0, 0) {
        let tier = tier_for_quality(VideoQuality::P1080);
        let notice = if requested_tier.label == tier.label {
            None
        } else {
            Some(format!(
                "This device did not report a maximum video size — using {}",
                tier.label
            ))
        };
        return Ok(ResolvedTier {
            tier,
            requested_label: requested_tier.label,
            notice,
        });
    }
    // Walk down from the request: 4k60 -> 4k -> 1080p -> 720p.
    let candidates = [
        VideoQuality::P4k60,
        VideoQuality::P4k30,
        VideoQuality::P1080,
        VideoQuality::P720,
    ];
    let requested_rank = rank(requested);
    for candidate in candidates {
        if rank(candidate) > requested_rank {
            continue;
        }
        let tier = tier_for_quality(candidate);
        if tier.fits_within(max_resolution) {
            let notice = if tier.label == requested_tier.label {
                None
            } else {
                Some(format!(
                    "{} not supported on this device — using {}",
                    requested_tier.label, tier.label
                ))
            };
            return Ok(ResolvedTier {
                tier,
                requested_label: requested_tier.label,
                notice,
            });
        }
    }
    // Even 720p does not fit: run at the device maximum itself
    // (even dimensions, 15 fps, conservative bitrate) rather
    // than failing the video or upscaling a smaller capture.
    // A maximum below one even pixel in either dimension
    // cannot encode at all — say so instead of returning a
    // 2x2 tier above the reported cap.
    let width = max_resolution.0 & !1;
    let height = max_resolution.1 & !1;
    if width < 2 || height < 2 {
        return Err(
            "Video sending is not available on this device — the call is audio-only; the camera still previews locally."
                .to_string(),
        );
    }
    let tier = VideoTier {
        label: "device maximum",
        width,
        height,
        fps: 15,
        bitrate_bps: 1_500_000,
    };
    Ok(ResolvedTier {
        tier,
        requested_label: requested_tier.label,
        notice: Some(format!(
            "This device reports a maximum video size of {}×{} — using that",
            max_resolution.0, max_resolution.1
        )),
    })
}

/// Rank of a quality preset, for the fallback walk.
fn rank(quality: VideoQuality) -> u8 {
    match quality {
        VideoQuality::P720 => 0,
        VideoQuality::P1080 => 1,
        VideoQuality::P4k30 => 2,
        VideoQuality::P4k60 => 3,
    }
}

/// A `VideoConfig` for a resolved tier: capture dimensions and
/// bitrate from the tier, `quality` set to the nearest named
/// preset for display only.
#[must_use]
pub fn video_config_for_tier(tier: &VideoTier) -> VideoConfig {
    let quality = match (tier.width, tier.height, tier.fps) {
        (3840, 2160, 60..) => VideoQuality::P4k60,
        (3840, 2160, _) => VideoQuality::P4k30,
        (1920, 1080, _) => VideoQuality::P1080,
        _ => VideoQuality::P720,
    };
    VideoConfig::with_dimensions(
        quality,
        tier.width,
        tier.height,
        tier.fps,
        tier.bitrate_bps / 1000,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_source_arbitration() {
        assert_eq!(
            active_video_source(false, false),
            Some(VideoContent::Camera)
        );
        // Camera off, not sharing: nothing is live.
        assert_eq!(active_video_source(false, true), None);
        // Sharing wins over camera-off both ways: stopping the
        // share with the camera off leaves nothing live, it does
        // not silently turn the camera back on.
        assert_eq!(active_video_source(true, false), Some(VideoContent::Screen));
        assert_eq!(active_video_source(true, true), Some(VideoContent::Screen));
    }

    #[test]
    fn video_content_labels() {
        assert_eq!(VideoContent::Camera.label(), "Camera");
        assert_eq!(VideoContent::Screen.label(), "Screen share");
        assert_eq!(VideoContent::Screen.sharing_text(), "Sharing your screen");
        assert_eq!(VideoContent::Camera.sharing_text(), "Camera");
        assert!(VideoContent::Screen.is_screen());
        assert!(!VideoContent::Camera.is_screen());
    }

    #[test]
    fn platform_caps_are_honest_on_this_build() {
        // Host build: the pure-Rust encoder exists, capped at
        // 1080p because 4K is unusable in software (measured
        // 2026-11-30, release, this sandbox: 720p ~7 fps,
        // 1080p ~3 fps, 4K ~0.5 fps — none of them real-time
        // 30 fps, so the cap is about what encodes at all, not
        // about a frame rate). Remote video decodes.
        #[cfg(not(target_os = "android"))]
        {
            let caps = platform_video_caps();
            assert!(caps.encoder_supported);
            assert_eq!(caps.max_resolution, (1920, 1080));
            assert!(caps.decoder_supported);
        }
        // Android: the caps must agree with the live probes —
        // the same probe functions, called the same way, must
        // give the same answers (the values themselves depend
        // on the device, so no fixed size is asserted here).
        #[cfg(target_os = "android")]
        {
            use crate::android_vp8::{Vp8Decoder, max_supported_resolution, vp8_encoder_supported};
            let caps = platform_video_caps();
            assert_eq!(caps.encoder_supported, vp8_encoder_supported());
            assert_eq!(caps.decoder_supported, Vp8Decoder::new().is_ok());
            if caps.encoder_supported {
                assert_eq!(caps.max_resolution, max_supported_resolution());
            } else {
                assert_eq!(caps.max_resolution, (0, 0));
            }
        }
    }

    #[test]
    fn tier_table_matches_the_spec() {
        // 720p / 1080p / 4k / 4k60: resolution + fps + bitrate.
        assert_eq!(
            tier_for_quality(VideoQuality::P720),
            VideoTier {
                label: "720p",
                width: 1280,
                height: 720,
                fps: 30,
                bitrate_bps: 2_500_000,
            }
        );
        assert_eq!(
            tier_for_quality(VideoQuality::P1080),
            VideoTier {
                label: "1080p",
                width: 1920,
                height: 1080,
                fps: 30,
                bitrate_bps: 8_000_000,
            }
        );
        assert_eq!(
            tier_for_quality(VideoQuality::P4k30),
            VideoTier {
                label: "4k",
                width: 3840,
                height: 2160,
                fps: 30,
                bitrate_bps: 25_000_000,
            }
        );
        assert_eq!(
            tier_for_quality(VideoQuality::P4k60),
            VideoTier {
                label: "4k60",
                width: 3840,
                height: 2160,
                fps: 60,
                bitrate_bps: 50_000_000,
            }
        );
        // The tier bitrates agree with VideoConfig (kbps there).
        for quality in [
            VideoQuality::P720,
            VideoQuality::P1080,
            VideoQuality::P4k30,
            VideoQuality::P4k60,
        ] {
            let tier = tier_for_quality(quality);
            assert_eq!(
                VideoConfig::new(quality).max_bitrate_kbps,
                tier.bitrate_bps / 1000
            );
            let config = video_config_for_tier(&tier);
            assert_eq!(
                config.capture_dimensions(),
                (tier.width, tier.height, tier.fps)
            );
            assert_eq!(config.max_bitrate_kbps, tier.bitrate_bps / 1000);
        }
    }

    #[test]
    fn resolve_tier_honours_the_request_when_it_fits() {
        let resolved = resolve_video_tier(VideoQuality::P4k60, (3840, 2160), true).unwrap();
        assert_eq!(resolved.tier.label, "4k60");
        assert_eq!(resolved.notice, None);
        let resolved = resolve_video_tier(VideoQuality::P1080, (3840, 2160), true).unwrap();
        assert_eq!(resolved.tier.label, "1080p");
        assert_eq!(resolved.notice, None);
    }

    #[test]
    fn resolve_tier_falls_back_and_says_so_honestly() {
        // A 1080p-capable device asked for 4k60 falls back to
        // 1080p and names the fallback exactly as the call screen
        // must show it.
        let resolved = resolve_video_tier(VideoQuality::P4k60, (1920, 1080), true).unwrap();
        assert_eq!(resolved.tier.label, "1080p");
        assert_eq!(
            resolved.notice.as_deref(),
            Some("4k60 not supported on this device — using 1080p")
        );
        // 4k on a 720p device falls back to 720p.
        let resolved = resolve_video_tier(VideoQuality::P4k30, (1280, 720), true).unwrap();
        assert_eq!(resolved.tier.label, "720p");
        assert_eq!(
            resolved.notice.as_deref(),
            Some("4k not supported on this device — using 720p")
        );
        // A request below the cap is never "upgraded".
        let resolved = resolve_video_tier(VideoQuality::P720, (3840, 2160), true).unwrap();
        assert_eq!(resolved.tier.label, "720p");
        assert_eq!(resolved.notice, None);
        // Unknown maximum: the safe middle, named as such.
        let resolved = resolve_video_tier(VideoQuality::P4k60, (0, 0), true).unwrap();
        assert_eq!(resolved.tier.label, "1080p");
        assert!(
            resolved
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("did not report a maximum video size"))
        );
    }

    #[test]
    fn resolve_tier_below_720p_uses_the_device_maximum() {
        let resolved = resolve_video_tier(VideoQuality::P1080, (640, 480), true).unwrap();
        assert_eq!(resolved.tier.label, "device maximum");
        assert_eq!((resolved.tier.width, resolved.tier.height), (640, 480));
        assert_eq!(resolved.tier.fps, 15);
        assert!(
            resolved
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("640×480"))
        );
        // Odd maxima are rounded down to even dimensions: VP8
        // needs even sizes, and rounding up would exceed the cap.
        let resolved = resolve_video_tier(VideoQuality::P1080, (641, 479), true).unwrap();
        assert_eq!((resolved.tier.width, resolved.tier.height), (640, 478));
        // A degenerate maximum cannot encode: no tier above
        // the reported cap is invented for it.
        assert!(resolve_video_tier(VideoQuality::P720, (1, 720), true).is_err());
        assert!(resolve_video_tier(VideoQuality::P720, (1280, 0), true).is_err());
    }

    #[test]
    fn resolve_tier_without_an_encoder_is_audio_only() {
        let error = resolve_video_tier(VideoQuality::P1080, (3840, 2160), false).unwrap_err();
        assert!(error.contains("not available on this device"));
        assert!(error.contains("audio-only"));
    }
}
