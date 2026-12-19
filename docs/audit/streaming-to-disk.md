# Streaming-to-disk (unlimited slice, 2026-12-19)

Directive: Jami-style, nothing capped — large file/text/story/voice
must not be bounded by in-memory buffers. Only physical
bandwidth/storage/memory-adaptive limits remain.

## What streams now

- **File send** (`aether-app` `send_media_source_to`): picked files
  hash via `blake3_hex_reader` (64 KiB blocks) and chunk from disk
  through `ChunkFrameStream` — header first, then one sealed
  64 KiB chunk per read. Previously `fs::read` + `chunk_frames`
  built a `Vec` of *every* sealed frame before sending anything.
  Queued-message flush resends the same streaming way.
- **File receive** (`file_transfer_app::DiskReassembler`): chunks
  seek-write into a sparse `<transfer_id>.partial` spool under
  `data_dir/incoming`; received indexes in a `HashSet` (no
  total-sized bitmap). Finalize stream-hashes and renames, never
  overwrites. Pool admission is unlimited count/size, peer-bound,
  first-header-wins; the soft RAM budget only tightens stale
  pruning. Core twins: `transfer::ChunkReader`,
  `reassemble_media_to_writer`.
- **Voice notes**: recording spools Opus packets to
  `voice-notes/voice-note-<uuid>.opus` as they encode (waveform
  buckets folded incrementally) and sends from the spool file;
  playback streams packet-by-packet (Opus) or 20 ms blocks (WAV)
  from disk. Duration unlimited, one packet in RAM.
- **Long text**: `split_long_text` sends >512 KiB text as
  sequenced `[i/n]` parts on char boundaries, each persisted and
  queued independently (1:1 and group share the path). Text
  length unlimited; no single frame approaches the transport
  bound.
- **Stories**: photo/video posts spool to `data_dir/story-media/`,
  send a chunked descriptor (`StoryMedia::chunked_descriptor`,
  no inline bytes, local path never on the wire) then 64 KiB
  `MediaChunk` frames per audience member, re-reading the spool
  per peer. Receivers spool chunks at offsets, verify size +
  BLAKE3 streaming, and only then insert the story; video plays
  from the local file in place. The 11 MiB inline cap and the
  512 MiB total-live-media cap are gone (constants kept legacy
  for source compatibility). Expired/deleted story files are
  swept in `refresh_stories_row`; delete also drops in-flight
  downloads.

## Honest remaining bounds

- **Metadata stripping** (default on) streams for both media
  containers (`metadata_strip_stream`) and documents
  PDF/OOXML/OLE (`document_strip_stream`, patch-plan/entry-wise;
  whole-buffer only over its structural caps or for bytes
  already in RAM).
- **Photo decode** still materialises the decoded RGBA image
  (viewer/thumbnail); the encoded bytes stream, pixels don't.
- **Backup v3** embeds media base64 in one payload (in-memory).
- **Scheduled-message body** bound (1 MiB in `schedule.rs`) and
  fragment-reassembly anti-DoS bounds (16/64 MiB buffered) remain
  as safety bounds, not product caps.
- Story chunk fan-out paces on node-queue capacity
  (`blocking_send` from the picker worker thread), so chunks
  are never dropped to a full queue; a peer offline for the
  whole 24 h simply never receives it (no server holds
  stories — unchanged, honest). Receivers validate the
  descriptor (authenticated sender, live window, MIME/name/
  hash shape) before opening a spool, reject short non-final
  chunks and replayed descriptors, and count only chunks
  that landed on disk. Cleanup keeps files referenced by
  live stories (own spools are not story-id-named) and gives
  unreferenced files a one-hour grace so an in-flight post
  or download is never swept mid-transfer.
- Long-text parts are separate bubbles with `[i/n]` prefixes,
  not one reassembled bubble.

## Verification

rustfmt (edition 2024) clean on touched files. Local
cargo test/clippy were lock-blocked by ~40 parallel slice builds
on the shared target dir; integrated fmt/clippy/test + CI is the
verdict, per build-cache-strategy. New tests:
`chunk_reader_streams_without_buffering_whole_file`,
`chunks_spool_to_disk_and_finalize_streaming`,
`long_text_splits_into_sequenced_parts`.
