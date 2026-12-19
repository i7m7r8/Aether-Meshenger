# Media metadata strip (privacy innovation)

Setting: Settings → Messages & privacy → **Strip media
metadata**, default **on** (Signal always strips; here it is
an explicit option, off = original file exactly as picked).

## Audit finding

Outgoing media was sent byte-for-byte as picked: a phone
photo's EXIF GPS coordinates, capture time, device make/model
and embedded thumbnail went to the recipient (and onward to
anyone they forwarded/shared it to). Stories, share-sheet and
export paths had the same leak. Nothing stripped anything.

## What strips, where

Core: `aether-media::metadata_strip::strip_media_metadata`,
magic-byte detection (never file name), lossless container
surgery — pixels/frames are never re-encoded.

| Format | Removed | Kept |
|---|---|---|
| JPEG | APP1–APP15 (EXIF/XMP/ICC/Photoshop…), COM | APP0 JFIF, APP14 Adobe (colour), scan data |
| PNG | eXIf, tEXt/zTXt/iTXt, tIME, iCCP, sPLT | structural + gAMA/cHRM/sRGB |
| WebP | EXIF, XMP chunks + VP8X feature flags | image/alpha/animation |
| GIF | comment, plain-text, application extensions (XMP) | graphic control, NETSCAPE/ANIMEXTS loop |
| MP4/MOV | udta/meta/uuid/©xyz/loci neutralised in place (`free` + zeroed, same size so `stco` offsets stay valid), mvhd/tkhd/mdhd creation+modification times zeroed | everything else, byte-length identical |
| MP3 | ID3v2 (incl. footer), ID3v1 trailer | audio frames |
| FLAC | all metadata blocks except STREAMINFO | audio frames |

Orientation exception: when EXIF orientation ≠ 1, a minimal
orientation-only EXIF (one SHORT tag — no GPS/time/device/
thumbnail) is synthesised for JPEG/PNG so photos don't turn
sideways. WebP orientation is not preserved (rare; the
picture shows unrotated rather than leaking the full EXIF).

Fail closed: a recognised but malformed container errors and
the send/share is refused, never silently passed through.
Unknown formats pass through and are reported unstripped.

Wired paths (all gated by the one setting):

- Chat media send (`send_media_bytes_to`, covers picker,
  scheduled, forwarded-to-current-chat): strip before hash/
  store/send; stripped copy written to `data_dir/media-sent/`
  becomes the record's local file, so resend, bubble, share
  and backup all carry the stripped bytes. Picked original
  untouched.
- Story photo/video post (`post_media_story`).
- Share sheet + export to shared storage
  (`stripped_share_copy`, copy in `data_dir/media-shared/`).
  Open-in-system-viewer keeps the stored file (own viewing).

Generated kinds (voice/video notes, stickers) skip stripping.

## Honest limits

- Documents (PDF, OOXML/ODF, legacy OLE Office) strip too —
  see `document-metadata-strip.md`. HEIC/AVIF EXIF/XMP items
  are zeroed in place through `iinf`/`iloc` (the `meta` box
  itself is kept, it describes the image).
- Forwarding a *received* file strips at forward time into a
  new media record; the original message/file is untouched.
- File name itself can leak (e.g. `IMG_20261219_…jpg` keeps
  its timestamp name); renaming on send is a separate option.
- Backup export includes stored media as-is — which is the
  stripped copy for anything sent with the setting on.

## Verification

Standalone harness (rotation + metadata_strip): 10/10 tests
pass, clippy pedantic `-D warnings` clean. Integrated
fmt/clippy/workspace test + Slint generation
(`on_strip_media_metadata_changed` /
`set_strip_media_metadata`) and a two-phone GPS-photo test
are the integrator/device proof still owed.

## Streaming stripper (no whole buffer)

`aether-media::metadata_strip_stream::strip_media_metadata_streaming`
strips every media container above (JPEG/PNG/WebP/GIF/MP4-MOV/
HEIC-AVIF/MP3/FLAC) from a `Read + Seek` source to a
`Write + Seek` sink through one fixed 64 KiB buffer
(`STREAM_STRIP_BUFFER_BYTES`): metadata blocks are seeked
over or zeroed while copying, payloads stream past, EXIF
orientation is read entry-by-entry from the TIFF block, and
the WebP RIFF size is patched by seeking back. Peak memory
is independent of file size, so unlimited-size media strips
without ever being read whole. Output must match the
whole-buffer stripper byte for byte (equivalence tests with
payloads several times the buffer); malformed containers
fail closed and the partial copy is deleted by the caller.

Wired paths: picked-file chat send, forward of a received
file, and share/export all stream-strip media containers
copy-to-copy (`strip_media_file_streaming` in the app);
unknown files share/send without being read at all. Only
documents (PDF/OOXML/OLE) still take the whole-buffer
document path — their rewrites (ZIP rebuild, in-place PDF
blanking, OLE sector chains) are not streamable the same
way — and bytes already in RAM (story/camera capture) keep
the in-memory stripper. The streaming entry point itself
errors on document magic rather than copying it unstripped.
