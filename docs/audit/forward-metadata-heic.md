# Forward-time metadata strip + HEIC audit

## Gaps found

1. **Forwarding leaked metadata.** Sending, stories and
   share/export stripped EXIF/GPS/tags when the setting was
   on, but forwarding reused the original `media_id` and the
   offline flush sent that file's bytes as-is. Forwarding a
   *received* photo therefore handed the next chat the
   original sender's GPS/time/device metadata even with
   stripping on.
2. **HEIC/AVIF was corrupted, not passed through.** The
   stripper routed every `ftyp` file to the MP4 path, which
   neutralises the `meta` box. For MP4 that box is metadata;
   for HEIC/AVIF it describes the image itself, so a stripped
   HEIC would not render. The Settings note claimed HEIC
   metadata was "not stripped yet" — the reality was worse.

## Fixes

- `forward_message_stripped` (app): when stripping is on and
  the forwarded media bytes would change, a stripped copy is
  written to `media-sent/` with its own media record (new id,
  hash, size) and the queued forward points at it. The
  original message/file are untouched. Malformed recognised
  media refuses the forward before any queued copy exists;
  if repointing the copy fails, the copy is deleted rather
  than letting the flush send the unstripped original.
- HEIF/AVIF brands (`heic`, `mif1`, `avif`, …) are detected
  from `ftyp` and take a dedicated path: `meta` is preserved,
  `Exif` and XMP `mime` items are located through
  `iinf`/`iloc` and their data extents zeroed in place (same
  size, offsets stay valid, image items untouched).
  Construction methods 0 (file offset) and 1 (`idat`) are
  handled; a metadata item that cannot be located or
  neutralised is an error (fail closed), never a leak.
  Top-level `uuid`/`udta` are neutralised as in MP4.
- `strip_outgoing_media` now also excludes the stored kind
  spelling `video_note` (it only matched `video-note`).
- Settings note (EN+BN) updated: forwarding and HEIC/AVIF
  are covered; document-file internals remain the honest
  limit.

## Honest limits

- Zeroed Exif/XMP items remain referenced from `iref`; the
  item exists but its data is empty, which decoders ignore.
  Item names/content-types (e.g. `Exif`, `application/rdf+xml`)
  remain — they carry no location/time/device data.
- Version 0/1 `infe` has no item type; only items explicitly
  named `exif`/`xmp` are neutralised there.
- Forwarding media whose local file is missing/unreadable
  keeps the old behaviour (queued, flush leaves it queued —
  no bytes, nothing leaks).
- Document files (PDF/Office/ZIP internals) still pass
  through unstripped, as the Settings note says.
- Two-phone proof owed: forward a received GPS-tagged photo
  and a HEIC photo with stripping on; recipient copy must
  have no EXIF and the HEIC must still render.
