# Media send quality (Signal style)

Settings -> Data & storage -> Media quality: **Standard**
(default, longest edge 2048 px, JPEG q80), **High**
(4096 px, q90), **Original** (exact file, the unlimited
escape hatch). Persisted in encrypted `ExtraSettings`
(`media_send_quality`, serde default Standard, so old
settings/backups load); the chip callback persists at
once and a Settings save preserves it.

## Send path

`send_media_source_to` (1:1, group, channel, scheduled —
every chat image send) transcodes `kind == "image"`
before hashing/recording/sending
(`media_quality_app::transcode_image`):

- decode with a 256 MiB allocation cap (decompression
  bomb bound, not a legitimate-photo cap);
- EXIF orientation applied to the pixels (the metadata
  stripper keeps that tag; re-encoding drops it, so
  without this a portrait photo would arrive sideways);
- Lanczos3 downscale to the quality's longest edge,
  never upscale;
- JPEG re-encode, or PNG when the image has real alpha;
- the re-encode is used only when smaller than the
  original — quality never grows a file;
- the travel file name's extension follows the new bytes
  (a PNG turned JPEG is named `.jpg`);
- picked files are only read whole when the header says
  <= 64 MP and <= 256 MiB; anything else streams
  untouched exactly as before.

## Video (Android MediaCodec)

`kind == "video"` on the same send path transcodes on
Android through the Java `org.aether.VideoTranscoder`
helper (JNI in `android.rs`: `probe_video_file` /
`transcode_video_file`): `MediaExtractor` probe, then
hardware decode (Surface) -> GLES scale/rotate ->
hardware H.264 encode -> `MediaMuxer` MP4, audio decoded
and re-encoded AAC in the same loop. The pure decision
is `media_quality_app::plan_video_transcode`:

- Standard fits a 1280x720 display box at 30 fps
  (~0.09 bits/pixel/frame, 128 kbps AAC); High fits
  1920x1080 at 60 fps (~0.11 bpp, 160 kbps AAC, 8 Mbps
  ceiling). Aspect preserved, even dimensions, never
  upscale, rotation baked into the pixels (muxer
  orientation hint stays 0).
- Transcode only when the source exceeds the box, the
  frame-rate cap, or the target bitrate by over 25%
  (unknown container bitrate is estimated from file
  size/duration); frames above the cap are dropped by
  presentation time. Baseline profile (no B-frames,
  monotonic muxer timestamps, universal decode), with a
  profile-less retry when an encoder refuses the pair.
- The output is kept only when smaller than the
  original; any failure deletes the partial output and
  the picked file goes exactly. The transcoded MP4
  lands in `media-sent/` as the local file, so queued
  resend / DHT mailbox seeding use the sent bytes.
  Bytes-in-RAM sends (scheduled) stage through a temp
  file. Group/channel sends share the path; stories and
  forwards do not re-apply quality (below).

## Honest limits

- **Desktop video is not transcoded** — no file
  transcoder there, so videos go as picked at every
  quality. The Settings note (EN+BN) says so.
- HDR (PQ/HLG) video goes as picked: an SDR surface
  re-encode would wash it out. So does video whose
  audio the AAC stage cannot carry faithfully (over
  2 channels or 48 kHz — no downmix/resample stage).
- No transcode progress UI: the send runs on the
  existing worker thread under the busy state, like the
  image re-encode; a long 4K video takes a while.
- Animated GIF/WebP are never touched (a still re-encode
  would kill the animation).
- Standard/High re-encode drops EXIF even when metadata
  stripping is off; the note says so. Original keeps
  everything.
- Forwarding and stories do not re-apply quality
  (Signal forwards the received bytes; story media has
  its own path).

## Verification

Unit tests in `media_quality_app`: settings round-trip +
fallback, Standard downscale/shrink to 2048, High keeps
3000 px, Original/animated/garbage pass through, alpha
stays PNG, EXIF orientation parse + apply; video plan:
720p/1080p box fit + bitrate, portrait rotation display
box, inside-quality pass-through, same-size high-bitrate
re-encode, fps cap + never upscale, HDR/unfaithful-audio
pass-through. `VideoTranscoder.java` compiles clean with
`javac -Xlint:all` against the android-36 jar (zero
warnings). Integrated compile/test not locally proven —
cargo sat on the parallel-agent build-directory lock;
integrator runs fmt/clippy `-D warnings`/workspace test
+ Android cross-check (JNI signatures) + manual CI,
especially Slint generation for
`media-send-quality` / `on_media_send_quality_changed`
and the chip row at 360 px EN+BN. Two-phone proof owed:
50 MP photo at Standard arrives <= 2048 px and much
smaller, portrait photo upright, Original byte-identical,
transparent PNG keeps alpha; 4K60 phone video at Standard
arrives 720p30 MP4 much smaller and upright (portrait
rotation baked), High arrives 1080p, already-720p video
byte-identical, WebM/HEVC input arrives playable MP4,
HDR video byte-identical, audio in sync, BN note 360 px.
