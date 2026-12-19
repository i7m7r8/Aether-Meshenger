# Document metadata strip (PDF / Office)

Same setting and paths as media stripping (Settings →
Messages & privacy → Strip media metadata, default on):
chat send, forward, share sheet and export all route through
the metadata stripper, which dispatches documents by magic
bytes to `aether-media::document_strip` (bytes already in
memory) or `aether-media::document_strip_stream` (files on
disk — see Streaming below).

## Audit finding

Documents went byte-for-byte: a PDF's Info dictionary
(title/author/creator/producer/dates), XMP packet and trailer
`/ID`; an Office file's core/app/custom properties (author,
company, manager, template path, edit times), thumbnail,
printer-settings device names, tracked-change/comment author
names and dates, embedded photo EXIF, and ZIP entry
timestamps; a legacy `.doc`'s SummaryInformation property
set. None of it was stripped.

## What strips

| Format | Removed | How |
|---|---|---|
| PDF | Info-dictionary strings (incl. custom keys), XMP metadata stream, trailer `/ID`; annotation author (`/T`), dates, subject, name, review state; form-field tooltip (`/TU`) and mapping name (`/TM`); embedded-file description/dates/checksum; `PieceInfo` last-modified; JavaScript action code (string and stream) | In place, same byte length — xref offsets stay valid. A FlateDecode XMP/JS stream is replaced by a same-length zlib stream of spaces. Dictionary-span classification (inline annot/field dicts included, classification inherited from enclosing dicts) so a widget's `/T` field name and filled `/V` survive while a markup annotation's `/T` author is blanked; strings/comments are skipped while scanning so lookalikes in comment text are never keys. |
| OOXML docx/xlsx/pptx | `docProps/core.xml`, `app.xml`, `custom.xml` emptied; thumbnail + printerSettings parts dropped with their relationships/content-type overrides; author/initials/date attributes and creator/date element text scrubbed in XML parts; embedded media EXIF stripped recursively; ZIP timestamps reset to 1980-01-01 | Archive rewritten (entries stored uncompressed; ZIP64 preserved). |
| ODF odt/ods/odp | `meta.xml` emptied, `Thumbnails/` dropped, same XML/media/timestamp scrub | Same rewrite; `mimetype` stays first. |
| Legacy OLE doc/xls/ppt | `SummaryInformation` + `DocumentSummaryInformation` property sets | Replaced in place (FAT/MiniFAT chains) with a valid empty property set, same size. |

Fail closed: encrypted PDF/Office, signed PDF (blanking
would silently invalidate the `/ByteRange` signature), XFA
form (definition and filled datasets in one stream), PDF
Info/XMP/annotation/form objects hidden in an object stream,
unsupported ZIP compression, or a malformed container errors
and the send/share is refused — never a silent pass-through. The Settings note says so (EN+BN); the
user can turn the setting off to send the original. A generic
ZIP (not OOXML/ODF) is not claimed as stripped.

## Honest limits

- PDF annotation comment text (`/Contents`, `/RC`), filled
  form-field values (`/V`), field names and embedded-file
  attachment names/bytes are document content the sender
  chose to send, not stripped. Stamp/free-text appearance
  streams can still render a name the author drew into them.
  Incremental-update history
  beyond the current Info/XMP objects: every plain revision
  of those objects is blanked, but deleted-content remnants
  elsewhere in the file are not hunted.
- Office: VBA projects (`vbaProject.bin`), custom XML data
  stores and embedded OLE objects can still carry author/path
  data; comment *text* and tracked-change *content* remain
  (only author/date attribution is scrubbed). Settings parts
  (`settings.xml`) are kept for compatibility.
- Rewriting OOXML/ODF stores entries uncompressed, so the
  sent file is larger; content is unchanged.
- File name itself can leak (separate rename option).

## Verification

Standalone harness (document_strip + stub media stripper,
flate2 from the lockfile): PDF tests 5/5 pass — Info/XMP/ID,
annotation/form/embedded-file/JS metadata blanked with
comment text, field names and filled values kept, JS stream
neutralised, signed/XFA/object-stream-annotation PDFs
refused; earlier suite — PDF Info/XMP/ID
blanked same-length, FlateDecode XMP replaced by a decodable
same-length zlib stream, encrypted/object-stream PDF refused,
OOXML core/thumbnail/printer/author/embedded-EXIF stripped
and re-readable, ODF meta/thumbnail stripped with `mimetype`
first, generic ZIP untouched, OLE summary emptied in place.
Clippy pedantic clean on the new module in the harness.
Integrated `cargo test -p aether-media` timed out on the
parallel agents' build-directory lock (no compiler output);
integrated fmt/clippy `-D warnings`/workspace test + the
`flate2` dependency edge in `Cargo.lock` (already in the tree
via aether-push) are the integrator's proof, plus a two-phone
send of a real Word/PDF file with properties set.

## Streaming (constant memory)

Picked/forwarded/shared document files no longer read whole:
`document_strip_stream::strip_document_metadata_streaming`
produces byte-identical output to the whole-buffer stripper
(equivalence-tested on every fixture above, plus deflated
entries, a >8 MiB embedded JPEG, and a 3 MB PDF content
stream with `/Info` straddling the scan chunk):

- PDF/OLE edits are same-length, so a patch plan is built
  from bounded reads (one chunked scan for keys/objects,
  each object's dictionary region only — never its content
  stream; OLE header/FAT/MiniFAT/directory sector by sector)
  and one copy pass applies the patches through a fixed
  64 KiB buffer.
- OOXML/ODF is rewritten entry by entry from the central
  directory: untouched parts stream through the
  decompressor (source CRC/size still verified, dropped
  parts included), local headers are patched by seeking
  back, embedded media over 8 MiB spools to an app-private
  temp file (exclusive create, deleted on drop, including
  error paths) and stream-strips from there.
- Two error kinds: `Refuse` is the fail-closed verdict
  (encrypted/signed/object-stream/malformed — send/share
  refused); `Fallback` means a bounded structure exceeded
  its streaming cap (PDF dictionary > 8 MiB, XML part
  > 64 MiB, > 2M structural items, unterminated PDF hex
  string), and the app then runs the authoritative
  whole-buffer stripper for that one file. Behaviour is
  identical either way; only memory differs.
- Equivalence testing exposed a whole-buffer privacy bug,
  fixed in the same slice: `blank_pdf_strings` treated the
  second `<` of a `<<` dictionary open as a hex-string
  start running to the next `>`, so Info values were only
  hex-digit-blanked (`Secret` → `S00r0t`, non-hex letters
  readable). It now skips `<<`; Info strings blank fully
  on both paths.
- Known informational divergence: `removed_blocks` can
  differ by a count in pathological overlaps (an orphan-XMP
  packet inside an already-replaced metadata stream, an
  `/ID` string inside the Info dictionary). Output bytes
  are the same; the count is only logged.
