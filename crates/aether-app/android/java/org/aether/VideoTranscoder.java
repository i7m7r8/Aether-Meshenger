package org.aether;

import android.graphics.SurfaceTexture;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaExtractor;
import android.media.MediaFormat;
import android.media.MediaMuxer;
import android.opengl.EGL14;
import android.opengl.EGLConfig;
import android.opengl.EGLContext;
import android.opengl.EGLDisplay;
import android.opengl.EGLSurface;
import android.opengl.GLES11Ext;
import android.opengl.GLES20;
import android.opengl.Matrix;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Surface;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Signal-style video send-quality transcode, requested from Rust
 * over JNI ({@code crates/aether-app/src/android.rs}).
 *
 * <p>Pipeline: {@link MediaExtractor} -&gt; hardware decoder
 * (Surface output) -&gt; GLES scale/rotate -&gt; hardware H.264
 * encoder input Surface -&gt; {@link MediaMuxer} MP4. Audio is
 * decoded to PCM and re-encoded AAC in the same loop, so the
 * output is one MP4 (H.264 + AAC) every peer can play whatever
 * container/codec was picked (WebM/VP9/HEVC included). Rotation
 * metadata is baked into the pixels: the output dimensions Rust
 * asks for are display dimensions, and the muxer orientation
 * hint stays 0, so players that ignore the hint still show the
 * video upright. Frames above the target frame rate are dropped
 * by presentation time, never duplicated.
 *
 * <p>Progress and cancel are keyed by a Rust-issued job id:
 * {@link #progressPermille(long)} reports measured
 * presentation-time over stated duration (monotonic, clamped;
 * -1 while the container states no duration), and
 * {@link #requestCancel(long)} asks the codec loop to stop
 * cooperatively — it checks between buffer operations,
 * deletes the partial output and returns {@code null}, and
 * Rust tells a user cancel (abort the send) from a codec
 * failure (send the original) by its own cancel flag.
 * Several jobs may run at once; the map is the only shared
 * state and each job removes its own entry when it ends.
 *
 * <p>Every failure returns {@code null} and deletes the partial
 * output; Rust then sends the original file exactly as picked.
 * Nothing here caps duration or file size (the unlimited rule):
 * the only bounds are a no-progress watchdog (a wedged codec
 * must not hang a send forever) and the pre-muxer sample queue
 * (encoder formats arrive before samples in practice; the queue
 * only covers the format-change race).
 *
 * <p>No androidx, min API 26: {@link MediaMuxer} (18),
 * {@code createInputSurface} (18), EGL14/GLES20 (17) and
 * {@code KEY_ROTATION} (23) are all below that.
 */
public final class VideoTranscoder {
    private static final String AVC = MediaFormat.MIMETYPE_VIDEO_AVC;
    private static final String AAC = MediaFormat.MIMETYPE_AUDIO_AAC;
    private static final long NO_PROGRESS_LIMIT_MS = 30_000;
    private static final long PENDING_QUEUE_LIMIT_BYTES = 16L * 1024 * 1024;

    /** Live jobs by Rust-issued id: progress + cancel flag. */
    private static final ConcurrentHashMap<Long, JobState> JOBS = new ConcurrentHashMap<>();

    /** Per-job progress/cancel state shared with Rust polls. */
    private static final class JobState {
        volatile int progressPermille = -1;
        volatile boolean cancelRequested;
    }

    /**
     * Measured progress of a running job in permille
     * (0..1000), -1 while unknown (no stated duration or
     * nothing rendered yet) or when no such job is running.
     */
    public static int progressPermille(long jobId) {
        JobState state = JOBS.get(jobId);
        return state == null ? -1 : state.progressPermille;
    }

    /**
     * Ask a running job to stop. Cooperative: the codec loop
     * notices between buffer operations, deletes its partial
     * output and returns {@code null}. Unknown ids are a
     * no-op (the job already ended).
     */
    public static void requestCancel(long jobId) {
        JobState state = JOBS.get(jobId);
        if (state != null) {
            state.cancelRequested = true;
        }
    }

    private VideoTranscoder() {}

    /**
     * Probe a picked video file.
     *
     * @return {@code long[] {width, height, rotationDegrees,
     *     durationUs, bitrateBps, fpsMilli, hasAudio,
     *     audioChannels, audioSampleRate, audioBitrateBps, hdr}}
     *     (width/height are coded dimensions; rotation is
     *     0/90/180/270; unknown values are 0; hdr is 1 for
     *     PQ/HLG transfer, which Rust refuses to transcode
     *     rather than wash out to SDR), or {@code null} when
     *     there is no video track or the file cannot be read.
     */
    public static long[] probe(String path) {
        MediaExtractor extractor = new MediaExtractor();
        try {
            extractor.setDataSource(path);
            int video = -1;
            int audio = -1;
            for (int i = 0; i < extractor.getTrackCount(); i++) {
                String mime = extractor.getTrackFormat(i).getString(MediaFormat.KEY_MIME);
                if (mime == null) {
                    continue;
                }
                if (video < 0 && mime.startsWith("video/")) {
                    video = i;
                } else if (audio < 0 && mime.startsWith("audio/")) {
                    audio = i;
                }
            }
            if (video < 0) {
                return null;
            }
            MediaFormat format = extractor.getTrackFormat(video);
            long[] out = new long[11];
            out[0] = intOr(format, MediaFormat.KEY_WIDTH, 0);
            out[1] = intOr(format, MediaFormat.KEY_HEIGHT, 0);
            int rotation = intOr(format, MediaFormat.KEY_ROTATION, 0);
            out[2] = (rotation == 90 || rotation == 180 || rotation == 270) ? rotation : 0;
            out[3] = longOr(format, MediaFormat.KEY_DURATION, 0);
            out[4] = intOr(format, MediaFormat.KEY_BIT_RATE, 0);
            int fps = intOr(format, MediaFormat.KEY_FRAME_RATE, 0);
            out[5] = fps > 0 ? fps * 1000L : 0;
            if (audio >= 0) {
                MediaFormat audioFormat = extractor.getTrackFormat(audio);
                out[6] = 1;
                out[7] = intOr(audioFormat, MediaFormat.KEY_CHANNEL_COUNT, 0);
                out[8] = intOr(audioFormat, MediaFormat.KEY_SAMPLE_RATE, 0);
                out[9] = intOr(audioFormat, MediaFormat.KEY_BIT_RATE, 0);
            }
            int transfer = intOr(format, MediaFormat.KEY_COLOR_TRANSFER, 0);
            // 6 = ST2084 (PQ), 7 = HLG (MediaFormat.COLOR_TRANSFER_*).
            out[10] = (transfer == 6 || transfer == 7) ? 1 : 0;
            if (out[0] <= 0 || out[1] <= 0) {
                return null;
            }
            return out;
        } catch (IOException | RuntimeException e) {
            return null;
        } finally {
            extractor.release();
        }
    }

    /**
     * Transcode {@code inPath} to an MP4 at {@code outPath} with
     * display dimensions {@code outWidth}x{@code outHeight}
     * (even, never upscaled — Rust's plan guarantees both),
     * frame rate capped at {@code fps}, H.264 at
     * {@code videoBitrateBps} and AAC at {@code audioBitrateBps}
     * when the source has audio.
     *
     * @param jobId Rust-issued id keying progress/cancel (see
     *     {@link #progressPermille(long)}); 0 runs untracked.
     * @return {@code long[] {outWidth, outHeight, durationUs,
     *     framesRendered, framesDropped}} or {@code null} on any
     *     failure or user cancel (partial output deleted).
     */
    public static long[] transcode(
            String inPath,
            String outPath,
            int outWidth,
            int outHeight,
            int fps,
            int videoBitrateBps,
            int audioBitrateBps,
            long jobId) {
        return transcode(inPath, outPath, outWidth, outHeight, fps,
                videoBitrateBps, audioBitrateBps, jobId, 0, 0);
    }

    /**
     * Trimming transcode: keep only
     * {@code [trimStartUs, trimEndUs)} (0 end = to the end),
     * output timestamps restart at zero. Frames before the
     * start (sync-seek overshoot) and at/after the end are
     * dropped at decode; audio PCM is cut at sample
     * granularity so neither track leaks outside the range.
     */
    public static long[] transcode(
            String inPath,
            String outPath,
            int outWidth,
            int outHeight,
            int fps,
            int videoBitrateBps,
            int audioBitrateBps,
            long jobId,
            long trimStartUs,
            long trimEndUs) {
        JobState state = new JobState();
        if (jobId != 0) {
            JOBS.put(jobId, state);
        }
        Transcode job = new Transcode(
                inPath, outPath, outWidth, outHeight, fps, videoBitrateBps, audioBitrateBps,
                state, Math.max(0, trimStartUs), Math.max(0, trimEndUs));
        try {
            long[] result = job.run();
            state.progressPermille = 1000;
            return result;
        } catch (IOException | RuntimeException e) {
            job.cleanupAfterFailure();
            return null;
        } finally {
            if (jobId != 0) {
                JOBS.remove(jobId, state);
            }
        }
    }

    private static int intOr(MediaFormat format, String key, int fallback) {
        return format.containsKey(key) ? format.getInteger(key) : fallback;
    }

    private static long longOr(MediaFormat format, String key, long fallback) {
        return format.containsKey(key) ? format.getLong(key) : fallback;
    }

    /** One transcode job; all codec/EGL state lives here. */
    private static final class Transcode {
        private final String inPath;
        private final String outPath;
        private final int outWidth;
        private final int outHeight;
        private final int fps;
        private final int videoBitrateBps;
        private final int audioBitrateBps;
        private final JobState state;
        private final long trimStartUs;
        private final long trimEndUs;

        private MediaExtractor videoExtractor;
        private MediaExtractor audioExtractor;
        private MediaCodec videoDecoder;
        private MediaCodec videoEncoder;
        private MediaCodec audioDecoder;
        private MediaCodec audioEncoder;
        private MediaMuxer muxer;
        private InputSurface encoderSurface;
        private OutputSurface decoderSurface;
        private HandlerThread frameThread;

        private boolean hasAudio;
        private int rotation;
        private long durationUs;
        private int muxerVideoTrack = -1;
        private int muxerAudioTrack = -1;
        private boolean muxerStarted;
        private long pendingBytes;
        private final List<PendingSample> pending = new ArrayList<>();
        private long samplesWritten;
        private long framesRendered;
        private long framesDropped;
        private long lastProgressMs;

        Transcode(
                String inPath,
                String outPath,
                int outWidth,
                int outHeight,
                int fps,
                int videoBitrateBps,
                int audioBitrateBps,
                JobState state,
                long trimStartUs,
                long trimEndUs) {
            this.inPath = inPath;
            this.outPath = outPath;
            this.outWidth = outWidth;
            this.outHeight = outHeight;
            this.fps = fps;
            this.videoBitrateBps = videoBitrateBps;
            this.audioBitrateBps = audioBitrateBps;
            this.state = state;
            this.trimStartUs = trimStartUs;
            this.trimEndUs = trimEndUs;
        }

        /** Stop promptly when Rust forwarded a user cancel. */
        private void throwIfCancelled() throws IOException {
            if (state.cancelRequested) {
                throw new IOException("transcode cancelled by user");
            }
        }

        /**
         * Publish measured progress: presentation time over
         * stated duration, monotonic and clamped below 1000
         * while running (1000 is set only on success). No
         * stated duration leaves progress unknown (-1) rather
         * than inventing a percent.
         */
        private void reportProgress(long presentationTimeUs) {
            if (durationUs <= 0 || presentationTimeUs < 0) {
                return;
            }
            long span = (trimEndUs > 0 ? Math.min(trimEndUs, durationUs) : durationUs)
                    - trimStartUs;
            if (span <= 0) {
                return;
            }
            long permille = Math.max(0, presentationTimeUs - trimStartUs) * 1000L / span;
            int clamped = (int) Math.max(0, Math.min(999, permille));
            if (clamped > state.progressPermille) {
                state.progressPermille = clamped;
            }
        }

        long[] run() throws IOException {
            videoExtractor = new MediaExtractor();
            videoExtractor.setDataSource(inPath);
            int videoTrack = selectTrack(videoExtractor, "video/");
            if (videoTrack < 0) {
                throw new IOException("no video track");
            }
            MediaFormat videoFormat = videoExtractor.getTrackFormat(videoTrack);
            rotation = intOr(videoFormat, MediaFormat.KEY_ROTATION, 0);
            if (rotation != 90 && rotation != 180 && rotation != 270) {
                rotation = 0;
            }
            durationUs = longOr(videoFormat, MediaFormat.KEY_DURATION, 0);

            audioExtractor = new MediaExtractor();
            audioExtractor.setDataSource(inPath);
            int audioTrack = selectTrack(audioExtractor, "audio/");
            MediaFormat audioFormat = null;
            if (audioTrack >= 0) {
                audioFormat = audioExtractor.getTrackFormat(audioTrack);
                int channels = intOr(audioFormat, MediaFormat.KEY_CHANNEL_COUNT, 0);
                int sampleRate = intOr(audioFormat, MediaFormat.KEY_SAMPLE_RATE, 0);
                // No downmix/resample stage: refuse rather than
                // ship pitch-shifted or channel-scrambled audio;
                // Rust sends the original instead.
                if (channels < 1 || channels > 2 || sampleRate < 8000 || sampleRate > 48000) {
                    throw new IOException("unsupported audio shape");
                }
                hasAudio = true;
            }

            if (trimStartUs > 0) {
                videoExtractor.seekTo(trimStartUs, MediaExtractor.SEEK_TO_CLOSEST_SYNC);
                if (hasAudio) {
                    audioExtractor.seekTo(trimStartUs, MediaExtractor.SEEK_TO_CLOSEST_SYNC);
                }
            }
            if (trimEndUs > 0 && trimEndUs <= trimStartUs) {
                throw new IOException("empty trim range");
            }

            // Encoder first: its input Surface is the EGL target
            // the decoder surface renders into.
            videoEncoder = createVideoEncoder();
            Surface encoderInput = videoEncoder.createInputSurface();
            encoderSurface = new InputSurface(encoderInput);
            encoderSurface.makeCurrent();
            decoderSurface = new OutputSurface();
            frameThread = new HandlerThread("aether-transcode-frames");
            frameThread.start();
            decoderSurface.setFrameListener(new Handler(frameThread.getLooper()));

            String videoMime = videoFormat.getString(MediaFormat.KEY_MIME);
            videoDecoder = MediaCodec.createDecoderByType(videoMime);
            videoDecoder.configure(videoFormat, decoderSurface.surface(), null, 0);
            videoDecoder.start();
            videoEncoder.start();

            if (hasAudio) {
                String audioMime = audioFormat.getString(MediaFormat.KEY_MIME);
                audioDecoder = MediaCodec.createDecoderByType(audioMime);
                audioDecoder.configure(audioFormat, null, null, 0);
                audioDecoder.start();
                MediaFormat aacFormat = MediaFormat.createAudioFormat(
                        AAC,
                        intOr(audioFormat, MediaFormat.KEY_SAMPLE_RATE, 44100),
                        intOr(audioFormat, MediaFormat.KEY_CHANNEL_COUNT, 2));
                aacFormat.setInteger(MediaFormat.KEY_AAC_PROFILE,
                        MediaCodecInfo.CodecProfileLevel.AACObjectLC);
                aacFormat.setInteger(MediaFormat.KEY_BIT_RATE, audioBitrateBps);
                aacFormat.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 16384);
                audioEncoder = MediaCodec.createEncoderByType(AAC);
                audioEncoder.configure(aacFormat, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
                audioEncoder.start();
            }

            muxer = new MediaMuxer(outPath, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4);

            lastProgressMs = System.currentTimeMillis();
            boolean videoInputDone = false;
            boolean videoDecoderDone = false;
            boolean videoEncoderDone = false;
            boolean audioInputDone = !hasAudio;
            boolean audioDecoderDone = !hasAudio;
            boolean audioEncoderDone = !hasAudio;
            long lastRenderedPtsUs = Long.MIN_VALUE;
            long frameIntervalUs = fps > 0 ? 1_000_000L / fps : 0;

            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            while (!videoEncoderDone || !audioEncoderDone) {
                throwIfCancelled();
                boolean progress = false;

                // --- video: extractor -> decoder ---
                if (!videoInputDone) {
                    int index = videoDecoder.dequeueInputBuffer(0);
                    if (index >= 0) {
                        ByteBuffer buffer = videoDecoder.getInputBuffer(index);
                        int size = videoExtractor.readSampleData(buffer, 0);
                        if (size >= 0 && trimEndUs > 0
                                && videoExtractor.getSampleTime() >= trimEndUs) {
                            size = -1;
                        }
                        if (size < 0) {
                            videoDecoder.queueInputBuffer(index, 0, 0, 0,
                                    MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                            videoInputDone = true;
                        } else {
                            videoDecoder.queueInputBuffer(index, 0, size,
                                    videoExtractor.getSampleTime(), 0);
                            videoExtractor.advance();
                        }
                        progress = true;
                    }
                }
                // --- video: decoder -> GLES -> encoder surface ---
                if (!videoDecoderDone) {
                    int index = videoDecoder.dequeueOutputBuffer(info, 0);
                    if (index >= 0) {
                        boolean eos = (info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
                        boolean render = !eos && info.size > 0
                                && info.presentationTimeUs >= trimStartUs
                                && (trimEndUs == 0 || info.presentationTimeUs < trimEndUs);
                        if (render && frameIntervalUs > 0
                                && lastRenderedPtsUs != Long.MIN_VALUE
                                && info.presentationTimeUs
                                        < lastRenderedPtsUs + frameIntervalUs * 9 / 10) {
                            render = false;
                            framesDropped++;
                        }
                        reportProgress(info.presentationTimeUs);
                        videoDecoder.releaseOutputBuffer(index, render);
                        if (render) {
                            decoderSurface.awaitFrame(1000);
                            decoderSurface.drawFrame(rotation);
                            encoderSurface.setPresentationTime(
                                    (info.presentationTimeUs - trimStartUs) * 1000L);
                            encoderSurface.swapBuffers();
                            lastRenderedPtsUs = info.presentationTimeUs;
                            framesRendered++;
                        }
                        if (eos) {
                            videoDecoderDone = true;
                            videoEncoder.signalEndOfInputStream();
                        }
                        progress = true;
                    }
                }
                // --- video: encoder -> muxer ---
                if (!videoEncoderDone) {
                    int index = videoEncoder.dequeueOutputBuffer(info, 0);
                    if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        muxerVideoTrack = muxer.addTrack(videoEncoder.getOutputFormat());
                        maybeStartMuxer();
                        progress = true;
                    } else if (index >= 0) {
                        reportProgress(info.presentationTimeUs);
                        ByteBuffer buffer = videoEncoder.getOutputBuffer(index);
                        writeSample(true, buffer, info);
                        videoEncoder.releaseOutputBuffer(index, false);
                        if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) {
                            videoEncoderDone = true;
                        }
                        progress = true;
                    }
                }

                // --- audio: extractor -> decoder -> AAC -> muxer ---
                if (hasAudio) {
                    if (!audioInputDone) {
                        int index = audioDecoder.dequeueInputBuffer(0);
                        if (index >= 0) {
                            ByteBuffer buffer = audioDecoder.getInputBuffer(index);
                            int size = audioExtractor.readSampleData(buffer, 0);
                            if (size >= 0 && trimEndUs > 0
                                    && audioExtractor.getSampleTime() >= trimEndUs) {
                                size = -1;
                            }
                            if (size < 0) {
                                audioDecoder.queueInputBuffer(index, 0, 0, 0,
                                        MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                                audioInputDone = true;
                            } else {
                                audioDecoder.queueInputBuffer(index, 0, size,
                                        audioExtractor.getSampleTime(), 0);
                                audioExtractor.advance();
                            }
                            progress = true;
                        }
                    }
                    if (!audioDecoderDone) {
                        int index = audioDecoder.dequeueOutputBuffer(info, 0);
                        if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                            MediaFormat decoded = audioDecoder.getOutputFormat();
                            int channels = intOr(decoded, MediaFormat.KEY_CHANNEL_COUNT, 0);
                            int sampleRate = intOr(decoded, MediaFormat.KEY_SAMPLE_RATE, 0);
                            int wantChannels =
                                    intOr(audioFormat, MediaFormat.KEY_CHANNEL_COUNT, 0);
                            int wantRate = intOr(audioFormat, MediaFormat.KEY_SAMPLE_RATE, 0);
                            if ((channels > 0 && channels != wantChannels)
                                    || (sampleRate > 0 && sampleRate != wantRate)) {
                                throw new IOException("audio format changed mid-stream");
                            }
                            progress = true;
                        } else if (index >= 0) {
                            boolean eos =
                                    (info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0;
                            ByteBuffer pcm = audioDecoder.getOutputBuffer(index);
                            if (info.size > 0) {
                                feedAudioEncoder(pcm, info);
                            }
                            audioDecoder.releaseOutputBuffer(index, false);
                            if (eos) {
                                audioDecoderDone = true;
                                int encIndex = audioEncoder.dequeueInputBuffer(10_000);
                                if (encIndex >= 0) {
                                    audioEncoder.queueInputBuffer(encIndex, 0, 0, 0,
                                            MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                                } else {
                                    throw new IOException("audio encoder EOS starved");
                                }
                            }
                            progress = true;
                        }
                    }
                    if (!audioEncoderDone) {
                        int index = audioEncoder.dequeueOutputBuffer(info, 0);
                        if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                            muxerAudioTrack = muxer.addTrack(audioEncoder.getOutputFormat());
                            maybeStartMuxer();
                            progress = true;
                        } else if (index >= 0) {
                            ByteBuffer buffer = audioEncoder.getOutputBuffer(index);
                            writeSample(false, buffer, info);
                            audioEncoder.releaseOutputBuffer(index, false);
                            if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) {
                                audioEncoderDone = true;
                            }
                            progress = true;
                        }
                    }
                }

                if (progress) {
                    lastProgressMs = System.currentTimeMillis();
                } else {
                    if (System.currentTimeMillis() - lastProgressMs > NO_PROGRESS_LIMIT_MS) {
                        throw new IOException("transcode made no progress");
                    }
                    try {
                        Thread.sleep(5);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException("transcode interrupted");
                    }
                }
            }

            if (!muxerStarted || samplesWritten == 0 || framesRendered == 0) {
                throw new IOException("transcode produced no samples");
            }
            muxer.stop();
            long[] result = {outWidth, outHeight, durationUs, framesRendered, framesDropped};
            releaseAll();
            return result;
        }

        private MediaCodec createVideoEncoder() throws IOException {
            MediaFormat format = MediaFormat.createVideoFormat(AVC, outWidth, outHeight);
            format.setInteger(MediaFormat.KEY_COLOR_FORMAT,
                    MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            format.setInteger(MediaFormat.KEY_BIT_RATE, videoBitrateBps);
            format.setInteger(MediaFormat.KEY_BITRATE_MODE,
                    MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR);
            format.setInteger(MediaFormat.KEY_FRAME_RATE, Math.max(fps, 1));
            format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
            // Baseline profile: no B-frames (muxer timestamps stay
            // monotonic) and every peer player decodes it. Level
            // covers 1080p60; smaller outputs are inside it.
            format.setInteger(MediaFormat.KEY_PROFILE,
                    MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
            format.setInteger(MediaFormat.KEY_LEVEL,
                    MediaCodecInfo.CodecProfileLevel.AVCLevel42);
            MediaCodec encoder = MediaCodec.createEncoderByType(AVC);
            try {
                encoder.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            } catch (RuntimeException profileRefused) {
                // Some encoders refuse an explicit profile/level
                // pair; retry with the encoder's own defaults
                // rather than failing the whole transcode.
                format.setInteger(MediaFormat.KEY_PROFILE, 0);
                format.setInteger(MediaFormat.KEY_LEVEL, 0);
                encoder.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            }
            return encoder;
        }

        private void feedAudioEncoder(ByteBuffer pcm, MediaCodec.BufferInfo info)
                throws IOException {
            // PCM chunks can exceed one encoder input buffer;
            // slice them, keeping the presentation time of the
            // first slice (AAC frame times derive from sample
            // count, so later slices need no own timestamp).
            pcm.position(info.offset);
            pcm.limit(info.offset + info.size);
            // Cut PCM at sample granularity to the trim range:
            // 16-bit samples, channel count from the decoder
            // format is baked into the byte rate below via
            // the encoder format the caller configured.
            int channels = Math.max(1,
                    intOr(audioEncoder.getInputFormat(), MediaFormat.KEY_CHANNEL_COUNT, 2));
            int sampleRate = Math.max(1,
                    intOr(audioEncoder.getInputFormat(), MediaFormat.KEY_SAMPLE_RATE, 44100));
            int frameBytes = channels * 2;
            long startUs = info.presentationTimeUs;
            long frames = info.size / frameBytes;
            long endUs = startUs + frames * 1_000_000L / sampleRate;
            if (endUs <= trimStartUs || (trimEndUs > 0 && startUs >= trimEndUs)) {
                return;
            }
            long skipFrames = startUs < trimStartUs
                    ? (trimStartUs - startUs) * sampleRate / 1_000_000L : 0;
            long keepFrames = frames - skipFrames;
            if (trimEndUs > 0 && endUs > trimEndUs) {
                keepFrames = Math.min(keepFrames,
                        Math.max(0, (trimEndUs - Math.max(startUs, trimStartUs))
                                * sampleRate / 1_000_000L));
            }
            if (keepFrames <= 0) {
                return;
            }
            pcm.position(info.offset + (int) (skipFrames * frameBytes));
            pcm.limit(info.offset + (int) ((skipFrames + keepFrames) * frameBytes));
            info = new MediaCodec.BufferInfo();
            info.set(pcm.position(), pcm.remaining(),
                    Math.max(startUs, trimStartUs) - trimStartUs, 0);
            boolean first = true;
            while (pcm.hasRemaining()) {
                int index = audioEncoder.dequeueInputBuffer(10_000);
                if (index < 0) {
                    throw new IOException("audio encoder input starved");
                }
                ByteBuffer input = audioEncoder.getInputBuffer(index);
                int chunk = Math.min(input.capacity(), pcm.remaining());
                ByteBuffer slice = pcm.slice();
                slice.limit(chunk);
                input.clear();
                input.put(slice);
                pcm.position(pcm.position() + chunk);
                audioEncoder.queueInputBuffer(index, 0, chunk,
                        first ? info.presentationTimeUs : 0, 0);
                first = false;
            }
        }

        private void maybeStartMuxer() {
            if (muxerStarted || muxerVideoTrack < 0 || (hasAudio && muxerAudioTrack < 0)) {
                return;
            }
            muxer.start();
            muxerStarted = true;
            for (PendingSample sample : pending) {
                muxer.writeSampleData(
                        sample.video ? muxerVideoTrack : muxerAudioTrack,
                        sample.data, sample.info);
                samplesWritten++;
            }
            pending.clear();
            pendingBytes = 0;
        }

        private void writeSample(boolean video, ByteBuffer buffer, MediaCodec.BufferInfo info)
                throws IOException {
            if (info.size <= 0
                    || (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                return;
            }
            buffer.position(info.offset);
            buffer.limit(info.offset + info.size);
            if (muxerStarted) {
                muxer.writeSampleData(video ? muxerVideoTrack : muxerAudioTrack, buffer, info);
                samplesWritten++;
                return;
            }
            // Format-change race: hold a copy until the muxer
            // starts (bounded; formats arrive first in practice).
            pendingBytes += info.size;
            if (pendingBytes > PENDING_QUEUE_LIMIT_BYTES) {
                throw new IOException("muxer start starved");
            }
            ByteBuffer copy = ByteBuffer.allocateDirect(info.size);
            copy.put(buffer);
            copy.flip();
            MediaCodec.BufferInfo copyInfo = new MediaCodec.BufferInfo();
            copyInfo.set(0, info.size, info.presentationTimeUs, info.flags);
            pending.add(new PendingSample(video, copy, copyInfo));
        }

        private int selectTrack(MediaExtractor extractor, String prefix) {
            for (int i = 0; i < extractor.getTrackCount(); i++) {
                String mime = extractor.getTrackFormat(i).getString(MediaFormat.KEY_MIME);
                if (mime != null && mime.startsWith(prefix)) {
                    extractor.selectTrack(i);
                    return i;
                }
            }
            return -1;
        }

        void cleanupAfterFailure() {
            releaseAll();
            File out = new File(outPath);
            if (out.exists() && !out.delete()) {
                out.deleteOnExit();
            }
        }

        private void releaseAll() {
            releaseCodec(videoDecoder);
            releaseCodec(videoEncoder);
            releaseCodec(audioDecoder);
            releaseCodec(audioEncoder);
            videoDecoder = null;
            videoEncoder = null;
            audioDecoder = null;
            audioEncoder = null;
            if (decoderSurface != null) {
                decoderSurface.release();
                decoderSurface = null;
            }
            if (encoderSurface != null) {
                encoderSurface.release();
                encoderSurface = null;
            }
            if (frameThread != null) {
                frameThread.quitSafely();
                frameThread = null;
            }
            if (muxer != null) {
                try {
                    muxer.release();
                } catch (RuntimeException ignored) {
                    // Already stopped/released on the success path.
                }
                muxer = null;
            }
            if (videoExtractor != null) {
                videoExtractor.release();
                videoExtractor = null;
            }
            if (audioExtractor != null) {
                audioExtractor.release();
                audioExtractor = null;
            }
        }

        private void releaseCodec(MediaCodec codec) {
            if (codec == null) {
                return;
            }
            try {
                codec.stop();
            } catch (RuntimeException ignored) {
                // Never started or already stopped.
            }
            codec.release();
        }

        private static final class PendingSample {
            final boolean video;
            final ByteBuffer data;
            final MediaCodec.BufferInfo info;

            PendingSample(boolean video, ByteBuffer data, MediaCodec.BufferInfo info) {
                this.video = video;
                this.data = data;
                this.info = info;
            }
        }
    }

    /** EGL window surface wrapping the encoder input Surface. */
    private static final class InputSurface {
        private EGLDisplay display = EGL14.EGL_NO_DISPLAY;
        private EGLContext context = EGL14.EGL_NO_CONTEXT;
        private EGLSurface surface = EGL14.EGL_NO_SURFACE;
        private final Surface androidSurface;

        InputSurface(Surface androidSurface) {
            this.androidSurface = androidSurface;
            display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY);
            if (display == EGL14.EGL_NO_DISPLAY) {
                throw new RuntimeException("no EGL display");
            }
            int[] version = new int[2];
            if (!EGL14.eglInitialize(display, version, 0, version, 1)) {
                throw new RuntimeException("eglInitialize failed");
            }
            int[] configAttribs = {
                EGL14.EGL_RED_SIZE, 8,
                EGL14.EGL_GREEN_SIZE, 8,
                EGL14.EGL_BLUE_SIZE, 8,
                EGL14.EGL_ALPHA_SIZE, 8,
                EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                0x3142, 1, // EGL_RECORDABLE_ANDROID
                EGL14.EGL_NONE
            };
            EGLConfig[] configs = new EGLConfig[1];
            int[] numConfigs = new int[1];
            if (!EGL14.eglChooseConfig(display, configAttribs, 0, configs, 0, 1, numConfigs, 0)
                    || numConfigs[0] <= 0) {
                throw new RuntimeException("no recordable EGL config");
            }
            int[] contextAttribs = {EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE};
            context = EGL14.eglCreateContext(
                    display, configs[0], EGL14.EGL_NO_CONTEXT, contextAttribs, 0);
            checkEgl("eglCreateContext");
            int[] surfaceAttribs = {EGL14.EGL_NONE};
            surface = EGL14.eglCreateWindowSurface(
                    display, configs[0], androidSurface, surfaceAttribs, 0);
            checkEgl("eglCreateWindowSurface");
        }

        void makeCurrent() {
            if (!EGL14.eglMakeCurrent(display, surface, surface, context)) {
                throw new RuntimeException("eglMakeCurrent failed");
            }
        }

        void setPresentationTime(long nsecs) {
            // EGLExt.eglPresentationTimeANDROID (API 17+); via the
            // extension entry point constant-free call:
            android.opengl.EGLExt.eglPresentationTimeANDROID(display, surface, nsecs);
        }

        void swapBuffers() {
            if (!EGL14.eglSwapBuffers(display, surface)) {
                throw new RuntimeException("eglSwapBuffers failed");
            }
        }

        void release() {
            if (display != EGL14.EGL_NO_DISPLAY) {
                EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE,
                        EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT);
                if (surface != EGL14.EGL_NO_SURFACE) {
                    EGL14.eglDestroySurface(display, surface);
                }
                if (context != EGL14.EGL_NO_CONTEXT) {
                    EGL14.eglDestroyContext(display, context);
                }
                EGL14.eglTerminate(display);
            }
            display = EGL14.EGL_NO_DISPLAY;
            context = EGL14.EGL_NO_CONTEXT;
            surface = EGL14.EGL_NO_SURFACE;
            androidSurface.release();
        }

        private void checkEgl(String what) {
            int error = EGL14.eglGetError();
            if (error != EGL14.EGL_SUCCESS) {
                throw new RuntimeException(what + " EGL error 0x" + Integer.toHexString(error));
            }
        }
    }

    /**
     * Decoder output: a SurfaceTexture rendered through GLES
     * into the encoder surface, applying the texture matrix
     * (buffer orientation/crop) and the rotation metadata.
     */
    private static final class OutputSurface implements SurfaceTexture.OnFrameAvailableListener {
        private static final String VERTEX_SHADER =
                "uniform mat4 uMVPMatrix;\n"
                        + "uniform mat4 uSTMatrix;\n"
                        + "attribute vec4 aPosition;\n"
                        + "attribute vec4 aTextureCoord;\n"
                        + "varying vec2 vTextureCoord;\n"
                        + "void main() {\n"
                        + "  gl_Position = uMVPMatrix * aPosition;\n"
                        + "  vTextureCoord = (uSTMatrix * aTextureCoord).xy;\n"
                        + "}\n";
        private static final String FRAGMENT_SHADER =
                "#extension GL_OES_EGL_image_external : require\n"
                        + "precision mediump float;\n"
                        + "varying vec2 vTextureCoord;\n"
                        + "uniform samplerExternalOES sTexture;\n"
                        + "void main() {\n"
                        + "  gl_FragColor = texture2D(sTexture, vTextureCoord);\n"
                        + "}\n";
        private static final float[] QUAD = {
            -1f, -1f, 0f, 0f,
            1f, -1f, 1f, 0f,
            -1f, 1f, 0f, 1f,
            1f, 1f, 1f, 1f,
        };

        private final int textureId;
        private final SurfaceTexture surfaceTexture;
        private final Surface surface;
        private final int program;
        private final FloatBuffer quadBuffer;
        private final Object frameLock = new Object();
        private boolean frameAvailable;

        OutputSurface() {
            int[] textures = new int[1];
            GLES20.glGenTextures(1, textures, 0);
            textureId = textures[0];
            GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId);
            GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES,
                    GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR);
            GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES,
                    GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_LINEAR);
            GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES,
                    GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE);
            GLES20.glTexParameteri(GLES11Ext.GL_TEXTURE_EXTERNAL_OES,
                    GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE);
            surfaceTexture = new SurfaceTexture(textureId);
            surface = new Surface(surfaceTexture);
            program = buildProgram();
            quadBuffer = ByteBuffer.allocateDirect(QUAD.length * 4)
                    .order(ByteOrder.nativeOrder()).asFloatBuffer();
            quadBuffer.put(QUAD).position(0);
        }

        Surface surface() {
            return surface;
        }

        void setFrameListener(Handler handler) {
            surfaceTexture.setOnFrameAvailableListener(this, handler);
        }

        @Override
        public void onFrameAvailable(SurfaceTexture texture) {
            synchronized (frameLock) {
                frameAvailable = true;
                frameLock.notifyAll();
            }
        }

        void awaitFrame(long timeoutMs) {
            synchronized (frameLock) {
                long deadline = System.currentTimeMillis() + timeoutMs;
                while (!frameAvailable) {
                    long wait = deadline - System.currentTimeMillis();
                    if (wait <= 0) {
                        // Draw whatever is bound rather than hang
                        // the send; a stale frame beats a wedged
                        // transcode, and the watchdog bounds it.
                        return;
                    }
                    try {
                        frameLock.wait(wait);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
                frameAvailable = false;
            }
        }

        void drawFrame(int rotationDegrees) {
            surfaceTexture.updateTexImage();
            float[] texMatrix = new float[16];
            surfaceTexture.getTransformMatrix(texMatrix);
            float[] mvp = new float[16];
            Matrix.setIdentityM(mvp, 0);
            if (rotationDegrees != 0) {
                // Display rotation is clockwise; GL rotation is
                // counter-clockwise, hence the sign.
                Matrix.rotateM(mvp, 0, -rotationDegrees, 0f, 0f, 1f);
            }
            GLES20.glUseProgram(program);
            int position = GLES20.glGetAttribLocation(program, "aPosition");
            int texCoord = GLES20.glGetAttribLocation(program, "aTextureCoord");
            int mvpUniform = GLES20.glGetUniformLocation(program, "uMVPMatrix");
            int stUniform = GLES20.glGetUniformLocation(program, "uSTMatrix");
            GLES20.glUniformMatrix4fv(mvpUniform, 1, false, mvp, 0);
            GLES20.glUniformMatrix4fv(stUniform, 1, false, texMatrix, 0);
            quadBuffer.position(0);
            GLES20.glVertexAttribPointer(position, 2, GLES20.GL_FLOAT, false, 16, quadBuffer);
            GLES20.glEnableVertexAttribArray(position);
            quadBuffer.position(2);
            GLES20.glVertexAttribPointer(texCoord, 2, GLES20.GL_FLOAT, false, 16, quadBuffer);
            GLES20.glEnableVertexAttribArray(texCoord);
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0);
            GLES20.glBindTexture(GLES11Ext.GL_TEXTURE_EXTERNAL_OES, textureId);
            GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4);
            GLES20.glDisableVertexAttribArray(position);
            GLES20.glDisableVertexAttribArray(texCoord);
            GLES20.glUseProgram(0);
        }

        void release() {
            surface.release();
            surfaceTexture.release();
            GLES20.glDeleteTextures(1, new int[] {textureId}, 0);
            GLES20.glDeleteProgram(program);
        }

        private int buildProgram() {
            int vertex = loadShader(GLES20.GL_VERTEX_SHADER, VERTEX_SHADER);
            int fragment = loadShader(GLES20.GL_FRAGMENT_SHADER, FRAGMENT_SHADER);
            int prog = GLES20.glCreateProgram();
            GLES20.glAttachShader(prog, vertex);
            GLES20.glAttachShader(prog, fragment);
            GLES20.glLinkProgram(prog);
            int[] status = new int[1];
            GLES20.glGetProgramiv(prog, GLES20.GL_LINK_STATUS, status, 0);
            if (status[0] != GLES20.GL_TRUE) {
                throw new RuntimeException("GLES program link failed: "
                        + GLES20.glGetProgramInfoLog(prog));
            }
            return prog;
        }

        private int loadShader(int type, String source) {
            int shader = GLES20.glCreateShader(type);
            GLES20.glShaderSource(shader, source);
            GLES20.glCompileShader(shader);
            int[] status = new int[1];
            GLES20.glGetShaderiv(shader, GLES20.GL_COMPILE_STATUS, status, 0);
            if (status[0] != GLES20.GL_TRUE) {
                throw new RuntimeException("GLES shader compile failed: "
                        + GLES20.glGetShaderInfoLog(shader));
            }
            return shader;
        }
    }
}
