//! Android in-app video decode backend: `AMediaExtractor`
//! demux + `AMediaCodec` hardware decode, in-process.
//!
//! This is what replaces handing a received story/media video
//! to a system player app: the decrypted bytes stay inside
//! Aether, video frames come back as RGBA for the Slint viewer
//! and audio as interleaved i16 PCM for the speaker sink.
//! Supports whatever the device decodes (H.264/H.265/VP8/VP9/
//! AV1 video, AAC/Opus/Vorbis audio in MP4/WebM/MOV) — the
//! extractor reports the real MIME types, nothing is guessed.
//! An undecodable clip is an honest error, never a silent
//! black screen and never an external app.

#![cfg(target_os = "android")]

use std::ffi::CString;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr;

use ndk_sys as ffi;

use crate::android_vp8::{COLOR_FORMAT_YUV420_PLANAR, yuv_buffer_to_rgba};

#[link(name = "mediandk")]
unsafe extern "C" {}

/// `AMEDIACODEC_BUFFER_FLAG_END_OF_STREAM`.
const FLAG_EOS: u32 = 4;
/// `AMEDIACODEC_BUFFER_FLAG_CODEC_CONFIG`.
const FLAG_CODEC_CONFIG: u32 = 2;
/// Caps against hostile containers / codecs: track count,
/// decoded dimensions, events drained per pass, and how long
/// `next_event` waits with no progress before declaring the
/// clip ended instead of hanging the playback thread forever.
const MAX_TRACKS: usize = 64;
const MAX_PLAYER_PIXELS: u64 = 3840 * 2160;
const MAX_DRAIN_EVENTS: usize = 8;
const MAX_STALLED_PASSES: u32 = 1000; // ~2 s at the 2 ms poll

/// One decoded unit from [`AndroidPlayer::next_event`].
#[derive(Debug)]
pub enum PlayerEvent {
    /// RGBA8888 video frame at `pts_millis`.
    Video {
        /// RGBA bytes, `width * height * 4`.
        rgba: Vec<u8>,
        /// Frame width.
        width: u32,
        /// Frame height.
        height: u32,
        /// Presentation time.
        pts_millis: u64,
    },
    /// Interleaved i16 PCM at `pts_millis`.
    Audio {
        /// Interleaved samples.
        pcm: Vec<i16>,
        /// Sample rate Hz.
        sample_rate: u32,
        /// Channel count.
        channels: u32,
        /// Presentation time.
        pts_millis: u64,
    },
    /// Both tracks drained.
    Ended,
}

/// Clip facts known at open.
#[derive(Clone, Copy, Debug)]
pub struct PlayerInfo {
    /// Duration from container metadata (0 when absent).
    pub duration_millis: u64,
    /// Whether an audio track exists.
    pub has_audio: bool,
    /// Video width (0 until format known).
    pub width: u32,
    /// Video height.
    pub height: u32,
    /// Container rotation metadata (`rotation-degrees`,
    /// 0/90/180/270 clockwise to apply); 0 when absent.
    /// Decoded frames are in stored orientation — the
    /// viewer rotates them (see `crate::rotation`).
    pub rotation_degrees: i32,
}

struct Codec {
    ptr: *mut ffi::AMediaCodec,
    track: usize,
    input_done: bool,
    output_done: bool,
}

impl Drop for Codec {
    fn drop(&mut self) {
        // Safety: owned codec, stopped/deleted exactly once.
        unsafe {
            let _ = ffi::AMediaCodec_stop(self.ptr);
            let _ = ffi::AMediaCodec_delete(self.ptr);
        }
    }
}

/// In-process extractor + decoders for one clip. Owned by the
/// playback thread for its whole lifetime.
pub struct AndroidPlayer {
    extractor: *mut ffi::AMediaExtractor,
    video: Option<Codec>,
    audio: Option<Codec>,
    info: PlayerInfo,
    audio_rate: u32,
    audio_channels: u32,
    pending: Vec<PlayerEvent>,
    extractor_done: bool,
}

// Safety: raw NDK handles, used from one thread at a time
// (the playback thread owns the player).
unsafe impl Send for AndroidPlayer {}

fn status_ok(status: ffi::media_status_t) -> bool {
    status.0 == 0
}

unsafe fn format_i32(format: *mut ffi::AMediaFormat, key: &std::ffi::CStr) -> Option<i32> {
    let mut out = 0i32;
    // Safety: caller passes a live format.
    unsafe {
        if ffi::AMediaFormat_getInt32(format, key.as_ptr(), &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

unsafe fn format_i64(format: *mut ffi::AMediaFormat, key: &std::ffi::CStr) -> Option<i64> {
    let mut out = 0i64;
    // Safety: caller passes a live format.
    unsafe {
        if ffi::AMediaFormat_getInt64(format, key.as_ptr(), &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

unsafe fn format_string(format: *mut ffi::AMediaFormat, key: &std::ffi::CStr) -> Option<String> {
    let mut out: *const std::os::raw::c_char = ptr::null();
    // Safety: caller passes a live format; the string is
    // owned by the format and copied before it dies.
    unsafe {
        if ffi::AMediaFormat_getString(format, key.as_ptr(), &mut out) && !out.is_null() {
            Some(std::ffi::CStr::from_ptr(out).to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

impl AndroidPlayer {
    /// Open a clip file (app-private cache) for in-app decode.
    ///
    /// # Errors
    /// Human-readable reason when the container or codec is
    /// unsupported on this device.
    #[expect(clippy::too_many_lines)]
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("open video: {e}"))?;
        let len = file
            .metadata()
            .map_err(|e| format!("video size: {e}"))?
            .len();
        // Safety: extractor/codec pointers checked before use,
        // formats deleted on every path, tracks selected once.
        unsafe {
            let extractor = ffi::AMediaExtractor_new();
            if extractor.is_null() {
                return Err("media extractor unavailable".to_string());
            }
            let status = ffi::AMediaExtractor_setDataSourceFd(
                extractor,
                file.as_raw_fd(),
                0,
                i64::try_from(len).unwrap_or(i64::MAX),
            );
            if !status_ok(status) {
                let _ = ffi::AMediaExtractor_delete(extractor);
                return Err("unsupported video container".to_string());
            }
            let mut video = None;
            let mut audio = None;
            let mut info = PlayerInfo {
                duration_millis: 0,
                has_audio: false,
                width: 0,
                height: 0,
                rotation_degrees: 0,
            };
            let (mut audio_rate, mut audio_channels) = (48_000u32, 2u32);
            for track in 0..ffi::AMediaExtractor_getTrackCount(extractor).min(MAX_TRACKS) {
                let format = ffi::AMediaExtractor_getTrackFormat(extractor, track);
                if format.is_null() {
                    continue;
                }
                let mime = format_string(format, c"mime").unwrap_or_default();
                let duration = format_i64(format, c"durationUs").unwrap_or(0);
                if duration > 0 {
                    info.duration_millis = info
                        .duration_millis
                        .max(u64::try_from(duration / 1000).unwrap_or(0));
                }
                let is_video = mime.starts_with("video/");
                let is_audio = mime.starts_with("audio/");
                if (is_video && video.is_none()) || (is_audio && audio.is_none()) {
                    if is_video {
                        info.width =
                            u32::try_from(format_i32(format, c"width").unwrap_or(0)).unwrap_or(0);
                        info.height =
                            u32::try_from(format_i32(format, c"height").unwrap_or(0)).unwrap_or(0);
                        if u64::from(info.width) * u64::from(info.height) > MAX_PLAYER_PIXELS {
                            ffi::AMediaFormat_delete(format);
                            let _ = ffi::AMediaExtractor_delete(extractor);
                            return Err("video dimensions too large".to_string());
                        }
                        info.rotation_degrees =
                            match format_i32(format, c"rotation-degrees").unwrap_or(0) {
                                r @ (0 | 90 | 180 | 270) => r,
                                _ => 0,
                            };
                    } else {
                        audio_rate = u32::try_from(format_i32(format, c"sample-rate").unwrap_or(0))
                            .unwrap_or(48_000);
                        if !(8_000..=192_000).contains(&audio_rate) {
                            audio_rate = 48_000;
                        }
                        audio_channels =
                            u32::try_from(format_i32(format, c"channel-count").unwrap_or(0))
                                .unwrap_or(2)
                                .clamp(1, 2);
                    }
                    match Self::make_codec(&mime, format, track) {
                        Ok(codec) => {
                            let _ = ffi::AMediaExtractor_selectTrack(extractor, track);
                            if is_video {
                                video = Some(codec);
                            } else {
                                audio = Some(codec);
                                info.has_audio = true;
                            }
                        }
                        Err(e) => {
                            ffi::AMediaFormat_delete(format);
                            if is_video {
                                let _ = ffi::AMediaExtractor_delete(extractor);
                                return Err(e);
                            }
                            // Audio codec missing: play silent,
                            // honestly (has_audio stays false).
                        }
                    }
                }
                ffi::AMediaFormat_delete(format);
            }
            if video.is_none() {
                let _ = ffi::AMediaExtractor_delete(extractor);
                return Err("no video track this device can decode".to_string());
            }
            Ok(Self {
                extractor,
                video,
                audio,
                info,
                audio_rate,
                audio_channels,
                pending: Vec::new(),
                extractor_done: false,
            })
        }
    }

    unsafe fn make_codec(
        mime: &str,
        format: *mut ffi::AMediaFormat,
        track: usize,
    ) -> Result<Codec, String> {
        let c_mime = CString::new(mime).map_err(|_| "bad mime".to_string())?;
        // Safety: caller passes a live format.
        unsafe {
            let ptr = ffi::AMediaCodec_createDecoderByType(c_mime.as_ptr());
            if ptr.is_null() {
                return Err(format!("no decoder for {mime} on this device"));
            }
            let status =
                ffi::AMediaCodec_configure(ptr, format, ptr::null_mut(), ptr::null_mut(), 0);
            if !status_ok(status) {
                let _ = ffi::AMediaCodec_delete(ptr);
                return Err(format!("decoder configure failed for {mime}"));
            }
            let status = ffi::AMediaCodec_start(ptr);
            if !status_ok(status) {
                let _ = ffi::AMediaCodec_delete(ptr);
                return Err(format!("decoder start failed for {mime}"));
            }
            Ok(Codec {
                ptr,
                track,
                input_done: false,
                output_done: false,
            })
        }
    }

    /// Clip facts.
    #[must_use]
    pub fn info(&self) -> PlayerInfo {
        self.info
    }

    /// Seek both tracks to the nearest sync sample at/before
    /// `millis` and flush the decoders.
    pub fn seek(&mut self, millis: u64) {
        // Safety: live extractor/codecs.
        unsafe {
            let _ = ffi::AMediaExtractor_seekTo(
                self.extractor,
                i64::try_from(millis.saturating_mul(1000)).unwrap_or(i64::MAX),
                ffi::SeekMode::AMEDIAEXTRACTOR_SEEK_PREVIOUS_SYNC,
            );
            for codec in [&mut self.video, &mut self.audio].into_iter().flatten() {
                let _ = ffi::AMediaCodec_flush(codec.ptr);
                codec.input_done = false;
                codec.output_done = false;
            }
        }
        self.pending.clear();
        self.extractor_done = false;
    }

    /// Next decoded event, feeding the decoders as needed.
    /// Blocks briefly (≤10 ms) waiting for output.
    pub fn next_event(&mut self) -> PlayerEvent {
        let mut stalled = 0u32;
        loop {
            if !self.pending.is_empty() {
                return self.pending.remove(0);
            }
            let video_done = self.video.as_ref().is_none_or(|c| c.output_done);
            let audio_done = self.audio.as_ref().is_none_or(|c| c.output_done);
            if video_done && audio_done {
                return PlayerEvent::Ended;
            }
            self.feed();
            self.drain(true);
            self.drain(false);
            if self.pending.is_empty() {
                // A corrupt clip / wedged codec must not hang
                // the playback thread forever.
                stalled += 1;
                if stalled >= MAX_STALLED_PASSES {
                    return PlayerEvent::Ended;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    fn feed(&mut self) {
        if self.extractor_done {
            // EOS may not have queued yet (no input buffer was
            // free when the extractor ran out); retry it here
            // or the decoders never finish and playback hangs.
            for codec in [&mut self.video, &mut self.audio].into_iter().flatten() {
                // Safety: live codec.
                unsafe { Self::queue_eos(codec) };
            }
            return;
        }
        // Safety: live extractor; sample buffer sized by the
        // extractor's own sample size.
        unsafe {
            let track = ffi::AMediaExtractor_getSampleTrackIndex(self.extractor);
            if track < 0 {
                self.extractor_done = true;
                for codec in [&mut self.video, &mut self.audio].into_iter().flatten() {
                    Self::queue_eos(codec);
                }
                return;
            }
            let track = usize::try_from(track).unwrap_or(usize::MAX);
            // Exact track match only: a sample from any other
            // track must never be fed into the audio decoder.
            let codec = if self.video.as_ref().is_some_and(|c| c.track == track) {
                self.video.as_mut()
            } else if self.audio.as_ref().is_some_and(|c| c.track == track) {
                self.audio.as_mut()
            } else {
                None
            };
            let Some(codec) = codec else {
                let _ = ffi::AMediaExtractor_advance(self.extractor);
                return;
            };
            if codec.input_done {
                let _ = ffi::AMediaExtractor_advance(self.extractor);
                return;
            }
            let index = ffi::AMediaCodec_dequeueInputBuffer(codec.ptr, 10_000);
            if index < 0 {
                return; // decoder full; drain first, retry
            }
            let index = usize::try_from(index).unwrap_or(0);
            let mut buf_size = 0usize;
            let buf = ffi::AMediaCodec_getInputBuffer(codec.ptr, index, &mut buf_size);
            if buf.is_null() {
                return;
            }
            let sample_size = ffi::AMediaExtractor_getSampleSize(self.extractor);
            if sample_size < 0 || usize::try_from(sample_size).unwrap_or(usize::MAX) > buf_size {
                // Oversized sample: drop it whole instead of
                // queueing a truncated buffer into the decoder.
                let _ = ffi::AMediaExtractor_advance(self.extractor);
                return;
            }
            let read = ffi::AMediaExtractor_readSampleData(self.extractor, buf, buf_size);
            let pts = ffi::AMediaExtractor_getSampleTime(self.extractor).max(0);
            let flags = ffi::AMediaExtractor_getSampleFlags(self.extractor);
            let codec_flags = if flags & 2 != 0 { FLAG_CODEC_CONFIG } else { 0 };
            let size = usize::try_from(read).unwrap_or(0);
            let _ = ffi::AMediaCodec_queueInputBuffer(
                codec.ptr,
                index,
                0,
                size,
                u64::try_from(pts).unwrap_or(0),
                codec_flags,
            );
            if !ffi::AMediaExtractor_advance(self.extractor) {
                // Last sample queued; EOS on next feed pass.
                self.extractor_done = true;
                for codec in [&mut self.video, &mut self.audio].into_iter().flatten() {
                    Self::queue_eos(codec);
                }
            }
        }
    }

    unsafe fn queue_eos(codec: &mut Codec) {
        if codec.input_done {
            return;
        }
        // Safety: live codec.
        unsafe {
            let index = ffi::AMediaCodec_dequeueInputBuffer(codec.ptr, 10_000);
            if index >= 0 {
                let _ = ffi::AMediaCodec_queueInputBuffer(
                    codec.ptr,
                    usize::try_from(index).unwrap_or(0),
                    0,
                    0,
                    0,
                    FLAG_EOS,
                );
                codec.input_done = true;
            }
        }
    }

    fn drain(&mut self, video: bool) {
        let mut drained: Vec<PlayerEvent> = Vec::new();
        let (rate, channels) = (self.audio_rate, self.audio_channels);
        let (fallback_w, fallback_h) = (self.info.width, self.info.height);
        let codec = if video {
            self.video.as_mut()
        } else {
            self.audio.as_mut()
        };
        let Some(codec) = codec else { return };
        if codec.output_done {
            return;
        }
        // Safety: live codec; buffers released exactly once;
        // output format deleted after reading.
        unsafe {
            // Bounded drain: a codec that keeps producing
            // output must not grow `pending` (each video event
            // is a full RGBA frame) without limit in one pass.
            for _ in 0..MAX_DRAIN_EVENTS {
                let mut info = ffi::AMediaCodecBufferInfo {
                    offset: 0,
                    size: 0,
                    presentationTimeUs: 0,
                    flags: 0,
                };
                let index = ffi::AMediaCodec_dequeueOutputBuffer(codec.ptr, &mut info, 0);
                if index < 0 {
                    break; // try-again / format-changed
                }
                let index = usize::try_from(index).unwrap_or(0);
                let mut buf_size = 0usize;
                let buf = ffi::AMediaCodec_getOutputBuffer(codec.ptr, index, &mut buf_size);
                let offset = usize::try_from(info.offset).unwrap_or(0);
                let size = usize::try_from(info.size).unwrap_or(0);
                let pts_millis = u64::try_from(info.presentationTimeUs.max(0) / 1000).unwrap_or(0);
                if !buf.is_null() && size > 0 && offset.saturating_add(size) <= buf_size {
                    let bytes = std::slice::from_raw_parts(buf.add(offset), size);
                    if video {
                        let format = ffi::AMediaCodec_getOutputFormat(codec.ptr);
                        let (w, h, cf, stride, slice) = if format.is_null() {
                            (
                                fallback_w,
                                fallback_h,
                                COLOR_FORMAT_YUV420_PLANAR,
                                fallback_w,
                                fallback_h,
                            )
                        } else {
                            let w = u32::try_from(format_i32(format, c"width").unwrap_or(0))
                                .unwrap_or(fallback_w);
                            let h = u32::try_from(format_i32(format, c"height").unwrap_or(0))
                                .unwrap_or(fallback_h);
                            let cf = format_i32(format, c"color-format")
                                .unwrap_or(COLOR_FORMAT_YUV420_PLANAR);
                            let stride = u32::try_from(format_i32(format, c"stride").unwrap_or(0))
                                .unwrap_or(w);
                            let slice =
                                u32::try_from(format_i32(format, c"slice-height").unwrap_or(0))
                                    .unwrap_or(h);
                            ffi::AMediaFormat_delete(format);
                            (w, h, cf, stride, slice)
                        };
                        if let Some(rgba) = yuv_buffer_to_rgba(bytes, w, h, cf, stride, slice) {
                            drained.push(PlayerEvent::Video {
                                rgba,
                                width: w,
                                height: h,
                                pts_millis,
                            });
                        }
                    } else {
                        let pcm: Vec<i16> = bytes
                            .chunks_exact(2)
                            .map(|c| i16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if !pcm.is_empty() {
                            drained.push(PlayerEvent::Audio {
                                pcm,
                                sample_rate: rate,
                                channels,
                                pts_millis,
                            });
                        }
                    }
                }
                let _ = ffi::AMediaCodec_releaseOutputBuffer(codec.ptr, index, false);
                if info.flags & FLAG_EOS != 0 {
                    codec.output_done = true;
                    break;
                }
            }
        }
        self.pending.extend(drained);
    }
}

impl Drop for AndroidPlayer {
    fn drop(&mut self) {
        // Codecs drop first (field order), then extractor.
        // Safety: owned extractor, deleted exactly once.
        unsafe {
            let _ = ffi::AMediaExtractor_delete(self.extractor);
        }
    }
}
