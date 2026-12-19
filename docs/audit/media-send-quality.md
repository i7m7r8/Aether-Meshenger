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
  Bytes-in-RAM sends stage through a temp file.
  Group/channel sends share the path.

## Stories and forwards

The same quality applies off the chat send path:

- **Stories** (`stories_app::post_media_story`): a picked
  photo goes through `transcode_outgoing_image_file`
  (the shared header-guarded read + `transcode_image`),
  a picked video through `transcode_outgoing_video`,
  before metadata stripping and spooling. The descriptor
  carries the posted bytes' extension, MIME type and
  dimensions (video dimensions probed from the spool,
  display orientation, instead of the old 0x0). The
  transcoded temp file is deleted once the spool holds
  the posted bytes. A banner cancel aborts the post
  before any story record exists.
- **Forwards** (`forward_message_stripped`): a received
  image/video with a local file is re-encoded at the
  chosen quality before stripping/renaming, and the
  forwarded copy gets its own media record (corrected
  extension + MIME, travel name extension follows the
  bytes even with privacy renaming off); the original
  message and file are untouched. A banner cancel
  aborts the forward before any queued copy exists —
  in a multi-select batch the remaining messages are
  counted refused rather than starting new transcodes
  behind the user's back. Media with no local file
  (not downloaded) forwards as before.
- The forward UI callback now runs the whole
  quality/strip/hash work on a worker thread
  (`run_in_background`, one batch at a time): it used to
  run inline on the UI thread, where a transcode banner
  could never paint and Cancel could never be tapped
  (the metadata strip of a large file blocked the UI
  the same way). Toast/error/refresh semantics are
  unchanged; a single failed forward keeps its pick for
  retry.

## Scheduled media

A due scheduled photo/video goes through the same
`send_media_source_to` quality path, with three rules
the audit pinned down:

- **Quality is chosen at send time**, not when the row
  was scheduled — the disappearing timer follows the
  same send-time rule, and the Settings note (EN+BN)
  says so. Changing Standard/High/Original between
  scheduling and the due time changes what goes out.
- **The stored file streams from its path**
  (`send_media_path_to`). It used to be read whole into
  RAM (`fs::read`) and, for video, staged through a
  temp copy before transcoding — a multi-GB scheduled
  video could OOM the app at its due time, against the
  unlimited rule. Now the photo path is the same
  header-guarded read as a picked file and the video
  transcodes straight from the stored file.
- **The work runs on a worker thread**, claimed per
  row (`claim_scheduled_media`) so the next 5 s flush
  cannot start a duplicate attempt while a transcode
  runs; it used to run inline on the node loop,
  stalling message/call polling for the whole
  transcode. The worker records the outcome (row
  deleted on success, short online retry on a
  transient failure, failed-with-reason otherwise)
  and repaints. A banner cancel therefore fails the
  row with "video send cancelled", retryable manually,
  never a silent original-size send. The stored source
  is never modified, so every retry re-applies quality
  to the untouched original — no generation loss.
  The claim is memory-only: process death mid-send
  leaves the row pending for the next launch.

The gap this audit found — the app UI only scheduled
text, and a scheduled media row's reply reference and
caption were not carried into the sent message — is
closed by the scheduled-media creation slice; see
`scheduled-media-creation.md`.

## Progress + cancel

While a video transcode runs it is registered in
`transcode_progress_app` under a process-unique job id
that also keys the Java helper's per-job state
(`ConcurrentHashMap` in `VideoTranscoder`). The send
worker polls the helper's measured permille every
200 ms (presentation time over stated duration, monotonic,
clamped; unknown duration stays indeterminate, never a
fake percent) and the UI shows a bottom banner: slowest
job's percent + bar, job count when several transcode at
once (concurrency is not capped), EN+BN strings, reduced
motion stills the indeterminate segment, and the
app-lock/verify overlays cover it.

Cancel semantics are deliberate: the banner's Cancel
button signals every running job, the poller forwards it
to Java (`requestCancel`), the codec loop stops between
buffer operations, deletes its partial output, and the
send aborts with "video send cancelled" (BN localised)
before any message record exists. It does **not** fall
back to sending the original at full size — that would
spend exactly the data the user declined; the banner
note says so. A codec *failure* still sends the
original, as before. For a scheduled video the cancel
fails that row with the reason, retryable like any other
scheduled failure. The button flips to "Cancelling…"
until the jobs actually end (cooperative stop: prompt,
not instantaneous; a wedged frame wait can add up to
~1 s). A cancel landing after the transcode finished —
banner already gone — does not recall the send.

## Honest limits

- **Desktop video is not transcoded** — no file
  transcoder there, so videos go as picked at every
  quality. The Settings note (EN+BN) says so.
- HDR (PQ/HLG) video goes as picked: an SDR surface
  re-encode would wash it out. So does video whose
  audio the AAC stage cannot carry faithfully (over
  2 channels or 48 kHz — no downmix/resample stage).
- Progress is presentation-time over the container's
  stated duration, so a container that lies about
  duration makes the percent lie the same way (clamped,
  monotonic). No stated duration = indeterminate bar.
- Animated GIF/WebP are never touched (a still re-encode
  would kill the animation).
- Standard/High re-encode drops EXIF even when metadata
  stripping is off; the note says so. Original keeps
  everything.

## Verification

Unit tests in `transcode_progress_app`: aggregate
slowest-determinate/count/cancelling, registry
begin/report-monotonic-clamped/cancel/finish. Unit tests
in `media_quality_app`: settings round-trip +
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
Progress/cancel proof owed on top: long 4K video shows
the banner with a rising measured percent, Cancel stops
it promptly with "video send cancelled" and no message
row on either phone, a second video sent during the
first shows count 2 and cancel stops both, a
duration-less container shows the indeterminate bar,
BN banner at 360 px, TalkBack reads the banner and the
Cancel button. Scheduled proof owed on top: a scheduled 4K video
due at Standard arrives 720p30 MP4 with the banner
showing and the node loop responsive (a message/call
during the transcode is not stalled), Cancel fails
the row with the reason and sends nothing, retry
re-sends at the then-chosen quality, a scheduled
large photo arrives <= 2048 px without an OOM, and
the BN Settings note mentions scheduled media.
Story/forward proof owed on top: 4K video
story at Standard posts 720p30 MP4 (descriptor `.mp4`,
real dimensions), Cancel on the banner posts nothing;
forwarding a received 4K video at Standard delivers
720p MP4 to the next chat and Cancel forwards nothing;
forwarding a large received photo at Standard delivers
<= 2048 px; Original story/forward byte-identical; BN
Settings note at 360 px.
