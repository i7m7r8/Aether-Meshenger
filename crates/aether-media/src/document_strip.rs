//! Document metadata stripping: PDF, OOXML/ODF (ZIP), legacy
//! OLE Office. Same contract as media stripping: magic-byte
//! detection, fail closed on a recognised container we cannot
//! safely clean, never claim an unknown format was stripped.
//!
//! PDF is neutralised in place (same byte length, so every
//! xref offset stays valid): Info-dictionary strings, the XMP
//! metadata stream and the trailer `/ID` are blanked, and so
//! is annotation/form metadata — annotation author (`/T`),
//! dates, subject, name and review state, form-field tooltip
//! (`/TU`) and mapping name (`/TM`), embedded-file
//! description/dates/checksum, `PieceInfo` last-modified, and
//! JavaScript action code. Annotation comment text and
//! filled form-field values are document content and stay.
//! An encrypted or signed PDF (stripping would invalidate
//! the signature), an XFA form, or Info/XMP/annotation/form
//! objects hidden in an object stream we cannot rewrite in
//! place, is an error — the send is refused rather than
//! leaking the original.
//!
//! OOXML (docx/xlsx/pptx) and ODF (odt/ods/odp) are ZIP
//! containers: the archive is rewritten with core/app/custom
//! properties emptied, thumbnails and printer settings
//! dropped (with their relationships), author/date attributes
//! scrubbed from XML parts, embedded media run through the
//! media stripper, and every ZIP entry timestamp reset to the
//! DOS epoch. Entries are stored uncompressed in the rewrite
//! (valid for every reader; size grows, content does not
//! change).
//!
//! Legacy OLE Office (.doc/.xls/.ppt) summary-information
//! property sets are replaced in place with a valid empty
//! property set, same size, via the FAT/MiniFAT sector chains.

use std::borrow::Cow;
use std::io::Read;

use crate::metadata_strip::{StripOutcome, strip_media_metadata};

/// Try to strip `bytes` as a document. `None` when the magic
/// is not a document container we handle.
#[must_use]
pub fn strip_document_metadata(bytes: &[u8]) -> Option<Result<StripOutcome<'_>, String>> {
    if bytes.starts_with(b"%PDF-") {
        Some(strip_pdf(bytes))
    } else if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        strip_zip_document(bytes)
    } else if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        Some(strip_ole(bytes))
    } else {
        None
    }
}

pub(crate) fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let mut at = 0;
    while at + needle.len() <= haystack.len() {
        if &haystack[at..at + needle.len()] == needle {
            out.push(at);
            at += needle.len();
        } else {
            at += 1;
        }
    }
    out
}

// ---------------------------------------------------------------- PDF

pub(crate) fn parse_ref_after(bytes: &[u8], mut at: usize) -> Option<(u32, u32)> {
    let skip_ws = |bytes: &[u8], mut i: usize| {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let number = |bytes: &[u8], mut i: usize| -> Option<(u32, usize)> {
        let start = i;
        let mut value: u64 = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            value = value * 10 + u64::from(bytes[i] - b'0');
            if value > u64::from(u32::MAX) {
                return None;
            }
            i += 1;
        }
        (i > start).then_some((u32::try_from(value).ok()?, i))
    };
    at = skip_ws(bytes, at);
    let (obj, next) = number(bytes, at)?;
    at = skip_ws(bytes, next);
    let (generation, next) = number(bytes, at)?;
    at = skip_ws(bytes, next);
    (bytes.get(at) == Some(&b'R')).then_some((obj, generation))
}

fn refs_for_key(bytes: &[u8], key: &[u8]) -> Vec<(u32, u32)> {
    let mut refs = Vec::new();
    for at in find_all(bytes, key) {
        // The key must end at a delimiter, not continue into a
        // longer name (`/Info` vs `/Information`).
        let after = at + key.len();
        if bytes.get(after).is_some_and(u8::is_ascii_alphanumeric) {
            continue;
        }
        if let Some(r) = parse_ref_after(bytes, after)
            && !refs.contains(&r)
        {
            refs.push(r);
        }
    }
    refs
}

/// Byte ranges of every plain `obj generation obj … endobj` for a ref.
fn object_ranges(bytes: &[u8], obj: u32, generation: u32) -> Vec<(usize, usize)> {
    let header = format!("{obj} {generation} obj");
    let mut ranges = Vec::new();
    for at in find_all(bytes, header.as_bytes()) {
        // Must start a line (or the file), not be the tail of a
        // larger object number.
        if at > 0 && !matches!(bytes[at - 1], b'\n' | b'\r') {
            continue;
        }
        let body_start = at + header.len();
        if let Some(end_rel) = find_all(&bytes[body_start..], b"endobj").first().copied() {
            ranges.push((body_start, body_start + end_rel));
        }
    }
    ranges
}

/// Blank every literal `(…)` and hex `<…>` string in a range,
/// same length. Returns how many strings were blanked.
pub(crate) fn blank_pdf_strings(out: &mut [u8], start: usize, end: usize) -> usize {
    let mut blanked = 0;
    let mut i = start;
    while i < end {
        match out[i] {
            b'(' => {
                let mut depth = 1usize;
                let mut j = i + 1;
                while j < end && depth > 0 {
                    match out[j] {
                        b'\\' => j += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                let inner_end = if depth == 0 { j - 1 } else { end };
                for b in &mut out[i + 1..inner_end] {
                    *b = b' ';
                }
                blanked += 1;
                i = j;
            }
            // `<<` opens a dictionary, not a hex string:
            // without this the second `<` started a "hex
            // string" running to the next `>`, leaving
            // non-hex letters of Info values readable.
            b'<' if out.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                let mut j = i + 1;
                while j < end && out[j] != b'>' {
                    j += 1;
                }
                if j < end {
                    for b in &mut out[i + 1..j] {
                        if b.is_ascii_hexdigit() {
                            *b = b'0';
                        }
                    }
                    blanked += 1;
                    i = j + 1;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    blanked
}

/// One `/Name` token in a PDF dictionary region, with `#xx`
/// escapes decoded. Strings and comments are skipped while
/// scanning, so a `/T (…)` lookalike inside comment text or a
/// content string is never mistaken for a dictionary key.
pub(crate) struct PdfName {
    pub(crate) name: String,
    pub(crate) end: usize,
}

pub(crate) fn pdf_name_tokens(bytes: &[u8], start: usize, end: usize) -> Vec<PdfName> {
    let mut tokens = Vec::new();
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'%' => {
                while i < end && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'(' => {
                let mut depth = 1usize;
                i += 1;
                while i < end && depth > 0 {
                    match bytes[i] {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => i += 2,
            b'>' if bytes.get(i + 1) == Some(&b'>') => i += 2,
            b'<' => {
                while i < end && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'/' => {
                let mut name = Vec::new();
                let mut j = i + 1;
                while j < end {
                    let b = bytes[j];
                    if b.is_ascii_whitespace()
                        || matches!(
                            b,
                            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                        )
                    {
                        break;
                    }
                    if b == b'#'
                        && j + 2 < end
                        && let (Some(hi), Some(lo)) = (
                            char::from(bytes[j + 1]).to_digit(16),
                            char::from(bytes[j + 2]).to_digit(16),
                        )
                    {
                        name.push(u8::try_from(hi * 16 + lo).unwrap_or(b'?'));
                        j += 3;
                    } else {
                        name.push(b);
                        j += 1;
                    }
                }
                if !name.is_empty() {
                    tokens.push(PdfName {
                        name: String::from_utf8_lossy(&name).into_owned(),
                        end: j,
                    });
                }
                i = j.max(i + 1);
            }
            _ => i += 1,
        }
    }
    tokens
}

pub(crate) fn skip_ws_comments(bytes: &[u8], mut i: usize, end: usize) -> usize {
    loop {
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < end && bytes[i] == b'%' {
            while i < end && !matches!(bytes[i], b'\n' | b'\r') {
                i += 1;
            }
        } else {
            return i;
        }
    }
}

/// Blank one value at `at` in place (literal/hex string,
/// array of strings, or — with `allow_name` — a name value
/// such as a review `/State`). Returns whether bytes changed.
pub(crate) fn blank_pdf_value(out: &mut [u8], at: usize, end: usize, allow_name: bool) -> bool {
    let before: Vec<u8> = out[at..end.min(out.len())].to_vec();
    match out.get(at) {
        Some(b'(' | b'<') if out.get(at + 1) != Some(&b'<') => {
            // Only this string: later strings in the dict
            // (annotation /Contents, field /V) are content.
            let value_end = if out[at] == b'(' {
                let mut depth = 1usize;
                let mut j = at + 1;
                while j < end && depth > 0 {
                    match out[j] {
                        b'\\' => j += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    j += 1;
                }
                j
            } else {
                let mut j = at + 1;
                while j < end && out[j] != b'>' {
                    j += 1;
                }
                (j + 1).min(end)
            };
            blank_pdf_strings(out, at, value_end);
        }
        Some(b'[') => {
            // Blank strings up to the matching bracket.
            let mut depth = 0usize;
            let mut j = at;
            while j < end {
                match out[j] {
                    b'(' => {
                        let mut inner = 1usize;
                        j += 1;
                        while j < end && inner > 0 {
                            match out[j] {
                                b'\\' => j += 1,
                                b'(' => inner += 1,
                                b')' => inner -= 1,
                                _ => {}
                            }
                            j += 1;
                        }
                        continue;
                    }
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            blank_pdf_strings(out, at, (j + 1).min(end));
        }
        Some(b'/') if allow_name => {
            let mut j = at + 1;
            while j < end
                && !out[j].is_ascii_whitespace()
                && !matches!(
                    out[j],
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
                )
            {
                out[j] = b'X';
                j += 1;
            }
        }
        _ => return false,
    }
    out[at..end.min(out.len())] != before[..]
}

/// Body ranges of every plain indirect object in the file.
fn plain_object_bodies(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut bodies = Vec::new();
    let mut line_start = 0;
    while line_start < bytes.len() {
        let mut i = line_start;
        let digits = |bytes: &[u8], mut i: usize| {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            (i > start).then_some(i)
        };
        if let Some(after_obj_num) = digits(bytes, i) {
            i = after_obj_num;
            if bytes.get(i) == Some(&b' ')
                && let Some(after_gen) = digits(bytes, i + 1)
                && bytes.get(after_gen..after_gen + 4) == Some(b" obj")
                && bytes
                    .get(after_gen + 4)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'<')
            {
                let body_start = after_gen + 4;
                if let Some(rel) = find_all(&bytes[body_start..], b"endobj").first().copied() {
                    bodies.push((body_start, body_start + rel));
                }
            }
        }
        match find_all(&bytes[line_start..], b"\n").first() {
            Some(rel) => line_start += rel + 1,
            None => break,
        }
    }
    bodies
}

/// Neutralise a stream object's data in place (JavaScript
/// action streams): same length, flate streams replaced by a
/// valid zlib stream of spaces.
fn neutralise_pdf_stream(
    out: &mut [u8],
    bytes: &[u8],
    start: usize,
    end: usize,
) -> Result<bool, String> {
    let body = &bytes[start..end];
    let Some(stream_rel) = find_all(body, b"stream").first().copied() else {
        return Ok(false);
    };
    let dict = &body[..stream_rel];
    let mut data_start = start + stream_rel + b"stream".len();
    if out.get(data_start) == Some(&b'\r') {
        data_start += 1;
    }
    if out.get(data_start) == Some(&b'\n') {
        data_start += 1;
    }
    let Some(rel) = find_all(&bytes[data_start..end], b"endstream")
        .first()
        .copied()
    else {
        return Err("malformed pdf: stream has no end".to_string());
    };
    let mut data_end = data_start + rel;
    while data_end > data_start && matches!(bytes[data_end - 1], b'\n' | b'\r') {
        data_end -= 1;
    }
    if data_end <= data_start {
        return Ok(false);
    }
    let len = data_end - data_start;
    if find_all(dict, b"FlateDecode").is_empty() {
        let changed = out[data_start..data_end].iter().any(|b| *b != b' ');
        out[data_start..data_end].fill(b' ');
        Ok(changed)
    } else {
        let Some(replacement) = zlib_spaces(len) else {
            return Err("pdf javascript stream too small to neutralise safely".to_string());
        };
        let changed = out[data_start..data_end] != replacement[..];
        out[data_start..data_end].copy_from_slice(&replacement);
        Ok(changed)
    }
}

/// Every `<< … >>` dictionary span in a region, nested spans
/// included. Strings/comments are skipped so `<<` inside
/// comment text cannot fake a dictionary.
pub(crate) fn pdf_dict_spans(bytes: &[u8], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'%' => {
                while i < end && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'(' => {
                let mut depth = 1usize;
                i += 1;
                while i < end && depth > 0 {
                    match bytes[i] {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                stack.push(i);
                i += 2;
            }
            b'<' => {
                while i < end && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                if let Some(open) = stack.pop() {
                    spans.push((open, i + 2));
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    spans
}

/// A zlib stream of exactly `len` bytes decoding to spaces
/// (stored blocks only), for replacing a `FlateDecode` XMP
/// stream in place.
pub(crate) fn zlib_spaces(len: usize) -> Option<Vec<u8>> {
    if len < 11 {
        return None;
    }
    // total = 2 (header) + payload + 5*blocks + 4 (adler)
    let blocks = (len - 6).div_ceil(65_540).max(1);
    let payload = len.checked_sub(6 + 5 * blocks)?;
    if payload > 65_535 * blocks {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&[0x78, 0x01]);
    let mut left = payload;
    for block in 0..blocks {
        let take = left.min(65_535);
        // Keep later blocks non-empty when possible; empty
        // stored blocks are legal padding either way.
        let take = if block + 1 < blocks && take == left && left > 0 {
            left - 1
        } else {
            take
        };
        out.push(u8::from(block + 1 == blocks));
        let take16 = u16::try_from(take).ok()?;
        out.extend_from_slice(&take16.to_le_bytes());
        out.extend_from_slice(&(!take16).to_le_bytes());
        out.resize(out.len() + take, b' ');
        left -= take;
    }
    if left != 0 {
        return None;
    }
    // Adler-32 of `payload` space bytes.
    let (mut a, mut b) = (1u64, 0u64);
    for _ in 0..payload {
        a = (a + 0x20) % 65_521;
        b = (b + a) % 65_521;
    }
    let adler = u32::try_from((b << 16) | a).ok()?;
    out.extend_from_slice(&adler.to_be_bytes());
    (out.len() == len).then_some(out)
}

pub(crate) const ANNOT_SUBTYPES: &[&str] = &[
    "Text",
    "Link",
    "FreeText",
    "Line",
    "Square",
    "Circle",
    "Polygon",
    "PolyLine",
    "Highlight",
    "Underline",
    "Squiggly",
    "StrikeOut",
    "Stamp",
    "Caret",
    "Ink",
    "Popup",
    "FileAttachment",
    "Sound",
    "Movie",
    "Widget",
    "Screen",
    "PrinterMark",
    "TrapNet",
    "Watermark",
    "3D",
    "Redact",
    "Projection",
    "RichMedia",
    "XFAWidget",
];

#[expect(clippy::too_many_lines)]
fn strip_pdf(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    if !find_all(bytes, b"/Encrypt").is_empty() {
        return Err("encrypted pdf: metadata cannot be stripped safely".to_string());
    }
    let mut out = bytes.to_vec();
    let mut removed = 0usize;

    // Trailer /ID [<…><…>] — a document fingerprint.
    for at in find_all(bytes, b"/ID") {
        let mut i = at + 3;
        while i < out.len() && out[i].is_ascii_whitespace() {
            i += 1;
        }
        if out.get(i) == Some(&b'[') {
            let close = find_all(&out[i..], b"]")
                .first()
                .map_or(out.len(), |rel| i + rel);
            if blank_pdf_strings(&mut out, i, close) > 0 {
                removed += 1;
            }
        }
    }

    for (obj, generation) in refs_for_key(bytes, b"/Info") {
        let ranges = object_ranges(bytes, obj, generation);
        if ranges.is_empty() {
            return Err("pdf info dictionary is inside an object stream; \
                 cannot strip safely"
                .to_string());
        }
        for (start, end) in ranges {
            if blank_pdf_strings(&mut out, start, end) > 0 {
                removed += 1;
            }
        }
    }

    for (obj, generation) in refs_for_key(bytes, b"/Metadata") {
        let ranges = object_ranges(bytes, obj, generation);
        if ranges.is_empty() {
            return Err("pdf xmp metadata is inside an object stream; \
                 cannot strip safely"
                .to_string());
        }
        for (start, end) in ranges {
            let body = &bytes[start..end];
            let Some(stream_rel) = find_all(body, b"stream").first().copied() else {
                continue;
            };
            let dict = &body[..stream_rel];
            let mut data_start = start + stream_rel + b"stream".len();
            if out.get(data_start) == Some(&b'\r') {
                data_start += 1;
            }
            if out.get(data_start) == Some(&b'\n') {
                data_start += 1;
            }
            // Exact length from a direct /Length when present.
            let declared = find_all(dict, b"/Length").first().and_then(|at| {
                let mut i = at + b"/Length".len();
                while i < dict.len() && dict[i].is_ascii_whitespace() {
                    i += 1;
                }
                let start_digits = i;
                let mut value: usize = 0;
                while i < dict.len() && dict[i].is_ascii_digit() {
                    value = value.checked_mul(10)? + usize::from(dict[i] - b'0');
                    i += 1;
                }
                (i > start_digits).then_some(value)
            });
            let data_end = match declared {
                Some(len)
                    if data_start + len <= end
                        && find_all(&bytes[data_start + len..end], b"endstream")
                            .first()
                            .is_some_and(|rel| *rel <= 2) =>
                {
                    data_start + len
                }
                _ => {
                    let Some(rel) = find_all(&bytes[data_start..end], b"endstream")
                        .first()
                        .copied()
                    else {
                        return Err("malformed pdf: metadata stream has no end".to_string());
                    };
                    let mut e = data_start + rel;
                    while e > data_start && matches!(bytes[e - 1], b'\n' | b'\r') {
                        e -= 1;
                    }
                    e
                }
            };
            let flate = !find_all(dict, b"FlateDecode").is_empty();
            let len = data_end - data_start;
            if flate {
                let Some(replacement) = zlib_spaces(len) else {
                    return Err("pdf xmp stream too small to neutralise safely".to_string());
                };
                out[data_start..data_end].copy_from_slice(&replacement);
            } else {
                let minimal: &[u8] = XMP_MINIMAL;
                if len >= minimal.len() {
                    out[data_start..data_start + minimal.len()].copy_from_slice(minimal);
                    out[data_start + minimal.len()..data_end].fill(b' ');
                } else {
                    out[data_start..data_end].fill(b' ');
                }
            }
            removed += 1;
        }
    }

    // Annotation / form / embedded-file / JavaScript metadata.
    // A signature's /ByteRange covers the whole file, so any
    // in-place blanking would silently invalidate it; an XFA
    // stream carries the form definition and filled datasets
    // together. Both fail closed like encryption.
    let bodies = plain_object_bodies(bytes);
    let mut js_stream_refs: Vec<(u32, u32)> = Vec::new();
    let mut has_objstm = false;
    let mut has_annot_or_form = false;
    for &(start, end) in &bodies {
        let dict_end = find_all(&bytes[start..end], b"stream")
            .first()
            .map_or(end, |rel| start + rel);
        let tokens = pdf_name_tokens(bytes, start, dict_end);
        let has = |key: &str| tokens.iter().any(|t| t.name == key);
        if has("ByteRange") {
            return Err("signed pdf: stripping metadata would invalidate \
                 the signature"
                .to_string());
        }
        if has("XFA") {
            return Err("pdf xfa form: metadata cannot be stripped safely".to_string());
        }
        has_objstm |= has("ObjStm");
        has_annot_or_form |= has("Annots") || has("AcroForm");
    }
    if has_objstm && has_annot_or_form {
        return Err("pdf annotations/form are inside an object stream; \
             cannot strip safely"
            .to_string());
    }
    // Classify every dictionary span (inline annotation /
    // field / params dicts included), inheriting the
    // classification of enclosing dicts, and blank metadata
    // keys only in their innermost dict — so a widget's /T
    // field name survives even inline on a page whose other
    // annotations lose their /T author.
    for &(start, end) in &bodies {
        let dict_end = find_all(&bytes[start..end], b"stream")
            .first()
            .map_or(end, |rel| start + rel);
        let spans = pdf_dict_spans(bytes, start, dict_end);
        let spans = if spans.is_empty() {
            vec![(start, dict_end)]
        } else {
            spans
        };
        let classify = |span: (usize, usize)| {
            let tokens = pdf_name_tokens(bytes, span.0, span.1);
            let has = |key: &str| tokens.iter().any(|t| t.name == key);
            let value_name = |key: &str| -> Option<String> {
                tokens
                    .iter()
                    .position(|t| t.name == key)
                    .and_then(|i| tokens.get(i + 1))
                    .map(|t| t.name.clone())
            };
            let subtype = value_name("Subtype");
            let obj_type = value_name("Type");
            (
                obj_type.as_deref() == Some("Annot")
                    || subtype
                        .as_deref()
                        .is_some_and(|s| ANNOT_SUBTYPES.contains(&s))
                    || has("Annots"),
                subtype.as_deref() == Some("Widget"),
                has("AcroForm") || has("FT"),
                matches!(obj_type.as_deref(), Some("Filespec" | "EmbeddedFile")) || has("EF"),
                value_name("S").as_deref() == Some("JavaScript"),
                has("PieceInfo"),
            )
        };
        for &span in &spans {
            let (mut is_annot, is_widget, mut is_form, mut is_filespec, mut is_js, mut piece) =
                classify(span);
            for &ancestor in &spans {
                if ancestor.0 <= span.0 && span.1 <= ancestor.1 && ancestor != span {
                    let (a, _, f, fs, js, p) = classify(ancestor);
                    is_annot |= a;
                    is_form |= f;
                    is_filespec |= fs;
                    is_js |= js;
                    piece |= p;
                }
            }
            if !is_annot && !is_form && !is_filespec && !is_js && !piece {
                continue;
            }
            let mut keys: Vec<&str> = Vec::new();
            if is_annot {
                if !is_widget {
                    keys.push("T");
                }
                keys.extend(["M", "CreationDate", "Subj", "NM", "Title"]);
            }
            if is_form {
                keys.extend(["TU", "TM"]);
            }
            if is_filespec {
                keys.extend(["Desc", "CreationDate", "ModDate", "CheckSum"]);
            }
            if piece {
                keys.push("LastModified");
            }
            for token in pdf_name_tokens(bytes, span.0, span.1) {
                // Only the innermost dict owning this token
                // acts on it.
                let innermost = spans
                    .iter()
                    .filter(|s| s.0 <= token.end && token.end <= s.1)
                    .min_by_key(|s| s.1 - s.0);
                if innermost != Some(&span) {
                    continue;
                }
                let allow_name = token.name == "State" && is_annot;
                if allow_name || keys.contains(&token.name.as_str()) {
                    let at = skip_ws_comments(bytes, token.end, span.1);
                    if blank_pdf_value(&mut out, at, span.1, allow_name) {
                        removed += 1;
                    }
                }
                if is_js && token.name == "JS" {
                    let at = skip_ws_comments(bytes, token.end, span.1);
                    if let Some(r) = parse_ref_after(bytes, at) {
                        if !js_stream_refs.contains(&r) {
                            js_stream_refs.push(r);
                        }
                    } else if blank_pdf_value(&mut out, at, span.1, false) {
                        removed += 1;
                    }
                }
            }
        }
    }
    for (obj, generation) in js_stream_refs {
        let ranges = object_ranges(bytes, obj, generation);
        if ranges.is_empty() {
            return Err("pdf javascript stream is inside an object stream; \
                 cannot strip safely"
                .to_string());
        }
        for (start, end) in ranges {
            if neutralise_pdf_stream(&mut out, bytes, start, end)? {
                removed += 1;
            }
        }
    }

    // Any orphan plain-text XMP packet left (not referenced
    // above) is blanked in place too.
    for at in find_all(&out.clone(), b"<x:xmpmeta") {
        if let Some(rel) = find_all(&out[at..], b"</x:xmpmeta>").first().copied() {
            let end = at + rel + b"</x:xmpmeta>".len();
            // Only blank packets that still carry content
            // beyond our minimal replacement.
            if end - at > 120 {
                out[at..end].fill(b' ');
                removed += 1;
            }
        }
    }

    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("pdf"),
        removed_blocks: removed,
    })
}

// ---------------------------------------------------------------- ZIP

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = u32::try_from(i).unwrap_or(0);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    table
}

/// Incremental CRC-32 (ZIP): feed chunks, read
/// `crc ^ 0xFFFF_FFFF` at the end. Starts at `0xFFFF_FFFF`.
pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(crc32_table);
    for &b in data {
        crc =
            table[usize::from(u8::try_from((crc ^ u32::from(b)) & 0xFF).unwrap_or(0))] ^ (crc >> 8);
    }
    crc
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

pub(crate) fn u16le(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
pub(crate) fn u32le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
pub(crate) fn u64le(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

pub(crate) struct ZipEntry {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
    pub(crate) dos_time: u16,
    pub(crate) dos_date: u16,
}

#[expect(clippy::too_many_lines)]
pub(crate) fn read_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    let malformed = |what: &str| format!("malformed zip: {what}");
    // End of central directory (last 64 KiB + fixed part).
    let search_from = bytes.len().saturating_sub(65_557);
    let mut eocd = None;
    for at in find_all(&bytes[search_from..], b"PK\x05\x06") {
        let at = search_from + at;
        if at + 22 <= bytes.len() {
            let comment = usize::from(u16le(bytes, at + 20).unwrap_or(0));
            if at + 22 + comment == bytes.len() {
                eocd = Some(at);
            }
        }
    }
    let eocd = eocd.ok_or_else(|| malformed("no end of central directory"))?;
    let mut count = u64::from(u16le(bytes, eocd + 10).unwrap_or(0));
    let mut cd_offset = u64::from(u32le(bytes, eocd + 16).unwrap_or(0));
    if count == 0xFFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64 locator sits just before the EOCD.
        if eocd < 20 || &bytes[eocd - 20..eocd - 16] != b"PK\x06\x07" {
            return Err(malformed("zip64 locator missing"));
        }
        let rec_at = usize::try_from(u64le(bytes, eocd - 12).ok_or_else(|| malformed("zip64"))?)
            .map_err(|_| malformed("zip64 offset"))?;
        if bytes.get(rec_at..rec_at + 4) != Some(b"PK\x06\x06") {
            return Err(malformed("zip64 record missing"));
        }
        count = u64le(bytes, rec_at + 32).ok_or_else(|| malformed("zip64"))?;
        cd_offset = u64le(bytes, rec_at + 48).ok_or_else(|| malformed("zip64"))?;
    }
    let mut at = usize::try_from(cd_offset).map_err(|_| malformed("central directory offset"))?;
    let mut entries = Vec::new();
    for _ in 0..count {
        if bytes.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(malformed("central directory entry"));
        }
        let flags = u16le(bytes, at + 8).unwrap_or(0);
        let method = u16le(bytes, at + 10).unwrap_or(0);
        let dos_time = u16le(bytes, at + 12).unwrap_or(0);
        let dos_date = u16le(bytes, at + 14).unwrap_or(0);
        let crc = u32le(bytes, at + 16).unwrap_or(0);
        let mut comp_size = u64::from(u32le(bytes, at + 20).unwrap_or(0));
        let mut size = u64::from(u32le(bytes, at + 24).unwrap_or(0));
        let name_len = usize::from(u16le(bytes, at + 28).unwrap_or(0));
        let extra_len = usize::from(u16le(bytes, at + 30).unwrap_or(0));
        let comment_len = usize::from(u16le(bytes, at + 32).unwrap_or(0));
        let mut local_offset = u64::from(u32le(bytes, at + 42).unwrap_or(0));
        let name_start = at + 46;
        let name_bytes = bytes
            .get(name_start..name_start + name_len)
            .ok_or_else(|| malformed("entry name"))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        // ZIP64 extra field carries the real values in order:
        // size, compressed size, local offset (only the ones
        // saturated in the fixed part).
        let extra_start = name_start + name_len;
        let extra = bytes
            .get(extra_start..extra_start + extra_len)
            .ok_or_else(|| malformed("entry extra"))?;
        let mut e = 0;
        while e + 4 <= extra.len() {
            let tag = u16le(extra, e).unwrap_or(0);
            let len = usize::from(u16le(extra, e + 2).unwrap_or(0));
            let body = extra
                .get(e + 4..e + 4 + len)
                .ok_or_else(|| malformed("extra field"))?;
            if tag == 0x0001 {
                let mut p = 0;
                let mut take = |slot: &mut u64| {
                    if *slot == 0xFFFF_FFFF {
                        if let Some(v) = u64le(body, p) {
                            *slot = v;
                        }
                        p += 8;
                    }
                };
                take(&mut size);
                take(&mut comp_size);
                take(&mut local_offset);
            }
            e += 4 + len;
        }
        at = extra_start + extra_len + comment_len;

        if flags & 1 != 0 {
            return Err("encrypted office document: metadata cannot be \
                 stripped safely"
                .to_string());
        }
        let local = usize::try_from(local_offset).map_err(|_| malformed("local offset"))?;
        if bytes.get(local..local + 4) != Some(b"PK\x03\x04") {
            return Err(malformed("local header"));
        }
        let l_name = usize::from(u16le(bytes, local + 26).unwrap_or(0));
        let l_extra = usize::from(u16le(bytes, local + 28).unwrap_or(0));
        let data_start = local + 30 + l_name + l_extra;
        let comp_len = usize::try_from(comp_size).map_err(|_| malformed("compressed size"))?;
        let comp = bytes
            .get(data_start..data_start + comp_len)
            .ok_or_else(|| malformed("entry data"))?;
        let data = match method {
            0 => comp.to_vec(),
            8 => {
                let mut decoder = flate2::read::DeflateDecoder::new(comp);
                let mut data = Vec::new();
                let limit = size.saturating_add(1);
                decoder
                    .by_ref()
                    .take(limit)
                    .read_to_end(&mut data)
                    .map_err(|_| malformed("deflate stream"))?;
                data
            }
            _ => {
                return Err(format!(
                    "office document uses unsupported zip compression \
                     method {method}; cannot strip safely"
                ));
            }
        };
        if u64::try_from(data.len()).unwrap_or(u64::MAX) != size || crc32(&data) != crc {
            return Err(malformed("entry size/crc mismatch"));
        }
        entries.push(ZipEntry {
            name,
            data,
            dos_time,
            dos_date,
        });
    }
    Ok(entries)
}

#[expect(clippy::too_many_lines)]
pub(crate) fn write_zip(entries: &[ZipEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let offset = out.len();
        let crc = crc32(&entry.data);
        let size = entry.data.len();
        let name = entry.name.as_bytes();
        let zip64 = size > 0xFFFF_FFFF || offset > 0xFFFF_FFFF;
        let flags: u16 = if entry.name.is_ascii() { 0 } else { 0x0800 };
        let mut extra = Vec::new();
        if zip64 {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&u64::try_from(size).unwrap_or(u64::MAX).to_le_bytes());
            extra.extend_from_slice(&u64::try_from(size).unwrap_or(u64::MAX).to_le_bytes());
            extra.extend_from_slice(&u64::try_from(offset).unwrap_or(u64::MAX).to_le_bytes());
        }
        let fixed = |v: usize| -> u32 {
            if zip64 {
                0xFFFF_FFFF
            } else {
                u32::try_from(v).unwrap_or(0xFFFF_FFFF)
            }
        };
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&if zip64 { 45u16 } else { 20 }.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // DOS time: epoch
        out.extend_from_slice(&0x21u16.to_le_bytes()); // 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&fixed(size).to_le_bytes());
        out.extend_from_slice(&fixed(size).to_le_bytes());
        out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(&u16::try_from(extra.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&entry.data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&45u16.to_le_bytes()); // version made by
        central.extend_from_slice(&if zip64 { 45u16 } else { 20 }.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&fixed(size).to_le_bytes());
        central.extend_from_slice(&fixed(size).to_le_bytes());
        central.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        central.extend_from_slice(&u16::try_from(extra.len()).unwrap_or(0).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&fixed(offset).to_le_bytes());
        central.extend_from_slice(name);
        central.extend_from_slice(&extra);
    }
    let cd_offset = out.len();
    out.extend_from_slice(&central);
    let count = entries.len();
    let zip64 = count > 0xFFFF || cd_offset > 0xFFFF_FFFF || central.len() > 0xFFFF_FFFF;
    if zip64 {
        let rec_at = out.len();
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(&u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(
            &u64::try_from(central.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&u64::try_from(cd_offset).unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u64::try_from(rec_at).unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let count16 = if zip64 {
        0xFFFF
    } else {
        u16::try_from(count).unwrap_or(0xFFFF)
    };
    out.extend_from_slice(&count16.to_le_bytes());
    out.extend_from_slice(&count16.to_le_bytes());
    let cd_size = if zip64 {
        0xFFFF_FFFF
    } else {
        u32::try_from(central.len()).unwrap_or(0xFFFF_FFFF)
    };
    let cd_off = if zip64 {
        0xFFFF_FFFF
    } else {
        u32::try_from(cd_offset).unwrap_or(0xFFFF_FFFF)
    };
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out
}

/// Scrub author/date attributes and creator/date element text
/// from an XML part. Returns (bytes, changed).
pub(crate) fn scrub_xml(xml: &[u8]) -> (Vec<u8>, bool) {
    let Ok(text) = std::str::from_utf8(xml) else {
        return (xml.to_vec(), false);
    };
    let mut out = text.to_string();
    let mut changed = false;
    for attr in [
        "author",
        "initials",
        "creator",
        "lastModifiedBy",
        "createdBy",
        "modifiedBy",
        "userName",
        "date",
    ] {
        for quote in ['"', '\''] {
            let needle = format!("{attr}={quote}");
            let mut search = 0;
            while let Some(rel) = out[search..].find(&needle) {
                let value_start = search + rel + needle.len();
                // Attribute name must not be the tail of a
                // longer name.
                let before = out[..search + rel].chars().next_back();
                if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-') {
                    search = value_start;
                    continue;
                }
                if let Some(end_rel) = out[value_start..].find(quote) {
                    if end_rel > 0 {
                        out.replace_range(value_start..value_start + end_rel, "");
                        changed = true;
                    }
                    search = value_start;
                } else {
                    break;
                }
            }
        }
    }
    for tag in [
        "dc:creator",
        "cp:lastModifiedBy",
        "meta:initial-creator",
        "meta:creator",
        "meta:printed-by",
        "meta:creation-date",
        "dc:date",
        "meta:print-date",
        "meta:editing-duration",
        "meta:editing-cycles",
        "meta:generator",
    ] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let mut search = 0;
        while let Some(rel) = out[search..].find(&open) {
            let value_start = search + rel + open.len();
            if let Some(end_rel) = out[value_start..].find(&close) {
                if end_rel > 0 && !out[value_start..value_start + end_rel].contains('<') {
                    out.replace_range(value_start..value_start + end_rel, "");
                    changed = true;
                }
                search = value_start;
            } else {
                break;
            }
        }
    }
    (out.into_bytes(), changed)
}

/// Remove XML elements (self-closing or paired) whose text
/// mentions any of `markers` (dropped-part relationships /
/// content-type overrides).
pub(crate) fn remove_xml_elements_mentioning(
    xml: &[u8],
    element: &str,
    markers: &[&str],
) -> (Vec<u8>, bool) {
    let Ok(text) = std::str::from_utf8(xml) else {
        return (xml.to_vec(), false);
    };
    let mut out = text.to_string();
    let mut changed = false;
    let open = format!("<{element}");
    loop {
        let mut removed_one = false;
        let mut search = 0;
        while let Some(rel) = out[search..].find(&open) {
            let start = search + rel;
            let Some(gt_rel) = out[start..].find('>') else {
                break;
            };
            let gt = start + gt_rel;
            let self_closing = out[..gt].ends_with('/');
            let end = if self_closing {
                gt + 1
            } else {
                let close = format!("</{element}>");
                match out[gt..].find(&close) {
                    Some(close_rel) => gt + close_rel + close.len(),
                    None => gt + 1,
                }
            };
            if markers.iter().any(|m| out[start..end].contains(m)) {
                out.replace_range(start..end, "");
                changed = true;
                removed_one = true;
                break;
            }
            search = end;
        }
        if !removed_one {
            break;
        }
    }
    (out.into_bytes(), changed)
}

/// Empty OOXML core-properties part (streaming stripper
/// writes the same bytes; one definition, no drift).
pub(crate) const CORE_XML_EMPTY: &[u8] =
    b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
      <cp:coreProperties \
      xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
      xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
      xmlns:dcterms=\"http://purl.org/dc/terms/\" \
      xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"/>";

/// Empty OOXML app/custom-properties part.
pub(crate) const APP_XML_EMPTY: &[u8] =
    b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
      <Properties \
      xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"/>";

/// Empty ODF meta part.
pub(crate) const META_XML_EMPTY: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
      <office:document-meta \
      xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
      xmlns:meta=\"urn:oasis:names:tc:opendocument:xmlns:meta:1.0\">\
      <office:meta/></office:document-meta>";

/// Minimal empty XMP packet replacing a plain-text PDF
/// metadata stream (padded with spaces to the same length).
pub(crate) const XMP_MINIMAL: &[u8] = b"<?xpacket begin=\"\"?><x:xmpmeta \
    xmlns:x=\"adobe:ns:meta/\"></x:xmpmeta><?xpacket end=\"w\"?>";

fn strip_zip_document(bytes: &[u8]) -> Option<Result<StripOutcome<'_>, String>> {
    // Cheap office sniff before full parse: a generic ZIP is
    // not claimed as stripped.
    let office_hint = !find_all(bytes, b"[Content_Types].xml").is_empty()
        || !find_all(bytes, b"META-INF/manifest.xml").is_empty();
    if !office_hint {
        return None;
    }
    Some(strip_office_zip(bytes))
}

fn strip_office_zip(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    let entries = read_zip(bytes)?;
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let ooxml = names.contains(&"[Content_Types].xml");
    let odf = names.contains(&"META-INF/manifest.xml") && names.contains(&"mimetype");
    if !ooxml && !odf {
        return Ok(StripOutcome {
            bytes: Cow::Borrowed(bytes),
            format: None,
            removed_blocks: 0,
        });
    }
    let mut removed = 0usize;
    let mut kept: Vec<ZipEntry> = Vec::new();
    for entry in entries {
        let lower = entry.name.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or_default();
        // Thumbnails and printer settings: dropped outright.
        if lower.starts_with("docprops/thumbnail.")
            || lower.starts_with("thumbnails/")
            || base.starts_with("printersettings")
        {
            removed += 1;
            continue;
        }
        let replacement: Option<&[u8]> = match lower.as_str() {
            "docprops/core.xml" => Some(CORE_XML_EMPTY),
            "docprops/app.xml" | "docprops/custom.xml" => Some(APP_XML_EMPTY),
            "meta.xml" => Some(META_XML_EMPTY),
            _ => None,
        };
        if let Some(replacement) = replacement {
            if entry.data != replacement {
                removed += 1;
            }
            kept.push(ZipEntry {
                data: replacement.to_vec(),
                ..entry
            });
            continue;
        }
        let mut data = entry.data.clone();
        // Embedded media carries its own EXIF etc.
        let media_part = lower.contains("/media/")
            || lower.starts_with("pictures/")
            || lower.starts_with("media/");
        if media_part {
            let outcome = strip_media_metadata(&data)?;
            if outcome.changed() {
                removed += outcome.removed_blocks;
                data = outcome.bytes.into_owned();
            }
        }
        // `lower` is already ASCII-lowercased, so an exact
        // extension match here is case-insensitive in effect.
        let extension = lower.rsplit_once('.').map(|(_, ext)| ext);
        if matches!(extension, Some("xml" | "rels")) {
            if extension == Some("rels") {
                let (scrubbed, changed) = remove_xml_elements_mentioning(
                    &data,
                    "Relationship",
                    &["thumbnail", "printerSettings"],
                );
                if changed {
                    removed += 1;
                    data = scrubbed;
                }
            }
            if lower == "[content_types].xml" {
                let (scrubbed, changed) = remove_xml_elements_mentioning(
                    &data,
                    "Override",
                    &["thumbnail", "printerSettings"],
                );
                if changed {
                    removed += 1;
                    data = scrubbed;
                }
            }
            let (scrubbed, changed) = scrub_xml(&data);
            if changed {
                removed += 1;
                data = scrubbed;
            }
        }
        if entry.dos_time != 0 || entry.dos_date != 0x21 {
            removed += 1;
        }
        kept.push(ZipEntry { data, ..entry });
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(write_zip(&kept))
        },
        format: Some(if ooxml { "ooxml" } else { "odf" }),
        removed_blocks: removed,
    })
}

// ---------------------------------------------------------------- OLE

#[expect(clippy::too_many_lines)]
fn strip_ole(bytes: &[u8]) -> Result<StripOutcome<'_>, String> {
    struct DirEntry {
        name: String,
        kind: u8,
        start: u32,
        size: u64,
    }
    let malformed = |what: &str| format!("malformed ole document: {what}");
    if bytes.len() < 512 {
        return Err(malformed("truncated header"));
    }
    let sector_shift = u16le(bytes, 30).unwrap_or(0);
    if !(7..=12).contains(&sector_shift) {
        return Err(malformed("sector size"));
    }
    let sector_size = 1usize << sector_shift;
    let mini_shift = u16le(bytes, 32).unwrap_or(0);
    if mini_shift > 12 {
        return Err(malformed("mini sector size"));
    }
    let mini_size = 1usize << mini_shift;
    let mini_cutoff = usize::try_from(u32le(bytes, 56).unwrap_or(4096)).unwrap_or(4096);
    let sector_at = |sid: u32| -> Option<usize> {
        let at = (usize::try_from(sid).ok()? + 1) * sector_size;
        (at + sector_size <= bytes.len()).then_some(at)
    };
    // FAT: DIFAT array in the header plus extra DIFAT sectors.
    let mut fat_sectors: Vec<u32> = Vec::new();
    for i in 0..109 {
        let sid = u32le(bytes, 76 + i * 4).unwrap_or(0xFFFF_FFFF);
        if sid != 0xFFFF_FFFF {
            fat_sectors.push(sid);
        }
    }
    let mut difat = u32le(bytes, 68).unwrap_or(0xFFFF_FFFF);
    let mut guard = 0;
    while difat != 0xFFFF_FFFE && difat != 0xFFFF_FFFF {
        guard += 1;
        if guard > 10_000 {
            return Err(malformed("difat chain loop"));
        }
        let at = sector_at(difat).ok_or_else(|| malformed("difat sector"))?;
        let per = sector_size / 4 - 1;
        for i in 0..per {
            let sid = u32le(bytes, at + i * 4).unwrap_or(0xFFFF_FFFF);
            if sid != 0xFFFF_FFFF {
                fat_sectors.push(sid);
            }
        }
        difat = u32le(bytes, at + per * 4).unwrap_or(0xFFFF_FFFF);
    }
    let fat_entry = |sid: u32| -> Option<u32> {
        let per = sector_size / 4;
        let fat_sid = *fat_sectors.get(usize::try_from(sid).ok()? / per)?;
        let at = sector_at(fat_sid)?;
        u32le(bytes, at + (usize::try_from(sid).ok()? % per) * 4)
    };
    let chain = |start: u32| -> Result<Vec<u32>, String> {
        let mut out = Vec::new();
        let mut sid = start;
        while sid != 0xFFFF_FFFE {
            if sid >= 0xFFFF_FFFA || out.len() > bytes.len() / sector_size + 1 {
                return Err(malformed("sector chain"));
            }
            if sector_at(sid).is_none() {
                return Err(malformed("sector out of range"));
            }
            out.push(sid);
            sid = fat_entry(sid).ok_or_else(|| malformed("fat entry"))?;
        }
        Ok(out)
    };
    // Directory entries.
    let dir_start = u32le(bytes, 48).unwrap_or(0xFFFF_FFFF);
    let mut dir_bytes = Vec::new();
    for sid in chain(dir_start)? {
        let at = sector_at(sid).ok_or_else(|| malformed("directory"))?;
        dir_bytes.extend_from_slice(&bytes[at..at + sector_size]);
    }
    let mut dir: Vec<DirEntry> = Vec::new();
    for chunk in dir_bytes.as_chunks::<128>().0 {
        let name_len = usize::from(u16le(chunk, 64).unwrap_or(0));
        if !(2..=64).contains(&name_len) {
            continue;
        }
        let units: Vec<u16> = chunk[..name_len - 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        dir.push(DirEntry {
            name: String::from_utf16_lossy(&units),
            kind: chunk[66],
            start: u32le(chunk, 116).unwrap_or(0xFFFF_FFFF),
            size: u64le(chunk, 120).unwrap_or(0),
        });
    }
    let root = dir.iter().find(|e| e.kind == 5);
    // MiniFAT chain.
    let minifat_start = u32le(bytes, 60).unwrap_or(0xFFFF_FFFF);
    let mut minifat: Vec<u32> = Vec::new();
    if minifat_start != 0xFFFF_FFFE && minifat_start != 0xFFFF_FFFF {
        for sid in chain(minifat_start)? {
            let at = sector_at(sid).ok_or_else(|| malformed("minifat"))?;
            for i in 0..sector_size / 4 {
                minifat.push(u32le(bytes, at + i * 4).unwrap_or(0xFFFF_FFFF));
            }
        }
    }
    let root_chain: Vec<u32> = match root {
        Some(root) if root.start != 0xFFFF_FFFF => chain(root.start)?,
        _ => Vec::new(),
    };

    let mut out = bytes.to_vec();
    let mut removed = 0usize;
    for entry in &dir {
        if entry.kind != 2 {
            continue;
        }
        let fmtid: Option<[u8; 16]> = match entry.name.as_str() {
            "\u{5}SummaryInformation" => Some([
                0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27,
                0xB3, 0xD9,
            ]),
            "\u{5}DocumentSummaryInformation" => Some([
                0x02, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C,
                0xF9, 0xAE,
            ]),
            _ => None,
        };
        let Some(fmtid) = fmtid else { continue };
        // A valid empty property set, zero-padded to the
        // stream's exact size.
        let size = usize::try_from(entry.size).map_err(|_| malformed("summary stream size"))?;
        let mut replacement = vec![0u8; size];
        if size >= 56 {
            replacement[0] = 0xFE;
            replacement[1] = 0xFF; // byte order
            replacement[24..28].copy_from_slice(&1u32.to_le_bytes());
            replacement[28..44].copy_from_slice(&fmtid);
            replacement[44..48].copy_from_slice(&48u32.to_le_bytes());
            replacement[48..52].copy_from_slice(&8u32.to_le_bytes());
            // property count at 52 stays 0
        }
        // Logical byte offsets of the stream in the file.
        let mut offsets: Vec<usize> = Vec::with_capacity(size);
        if size < mini_cutoff && mini_cutoff > 0 {
            // Mini stream inside the root entry's chain.
            let mut mini_sid = entry.start;
            while offsets.len() < size {
                if mini_sid >= 0xFFFF_FFFA {
                    return Err(malformed("mini chain"));
                }
                let mini_index = usize::try_from(mini_sid).map_err(|_| malformed("mini"))?;
                let byte_at = mini_index * mini_size;
                let root_sector = root_chain
                    .get(byte_at / sector_size)
                    .ok_or_else(|| malformed("mini stream range"))?;
                let base = sector_at(*root_sector).ok_or_else(|| malformed("root sector"))?
                    + byte_at % sector_size;
                for i in 0..mini_size {
                    if offsets.len() < size {
                        offsets.push(base + i);
                    }
                }
                mini_sid = *minifat
                    .get(mini_index)
                    .ok_or_else(|| malformed("minifat entry"))?;
                if offsets.len() >= size {
                    break;
                }
            }
        } else {
            for sid in chain(entry.start)? {
                let base = sector_at(sid).ok_or_else(|| malformed("stream"))?;
                for i in 0..sector_size {
                    if offsets.len() < size {
                        offsets.push(base + i);
                    }
                }
                if offsets.len() >= size {
                    break;
                }
            }
        }
        if offsets.len() < size {
            return Err(malformed("summary stream truncated"));
        }
        let original: Vec<u8> = offsets.iter().map(|at| bytes[*at]).collect();
        if original != replacement {
            for (at, byte) in offsets.iter().zip(&replacement) {
                out[*at] = *byte;
            }
            removed += 1;
        }
    }
    Ok(StripOutcome {
        bytes: if removed == 0 {
            Cow::Borrowed(bytes)
        } else {
            Cow::Owned(out)
        },
        format: Some("ole-office"),
        removed_blocks: removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !find_all(haystack, needle).is_empty()
    }

    #[test]
    fn pdf_info_xmp_and_id_blanked_same_length() {
        let xmp = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:Description dc:creator=\"Secret Author\"/></x:xmpmeta>";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n");
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Metadata 3 0 R >>\nendobj\n");
        pdf.extend_from_slice(
            b"2 0 obj\n<< /Title (Secret Title) /Author (Secret Author) \
              /CreationDate (D:20261219000000) /Custom <DEADBEEF> >>\nendobj\n",
        );
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n",
                xmp.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(xmp);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\ntrailer\n<< /Info 2 0 R \
              /ID [<ABCDEF0123456789><ABCDEF0123456789>] >>\n%%EOF\n",
        );
        let out = strip_document_metadata(&pdf).unwrap().unwrap();
        assert_eq!(out.format, Some("pdf"));
        assert_eq!(out.bytes.len(), pdf.len());
        assert!(!contains(&out.bytes, b"Secret"));
        assert!(!contains(&out.bytes, b"20261219"));
        assert!(!contains(&out.bytes, b"ABCDEF"));
        assert!(!contains(&out.bytes, b"DEADBEEF"));
        assert!(contains(&out.bytes, b"/Type /Catalog"));
    }

    #[test]
    fn pdf_flate_xmp_replaced_with_valid_zlib_spaces() {
        let stream = zlib_spaces(200).unwrap();
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Metadata 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "2 0 obj\n<< /Type /Metadata /Filter /FlateDecode \
                 /Length {} >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let out = strip_document_metadata(&pdf).unwrap().unwrap();
        assert_eq!(out.bytes.len(), pdf.len());
        // The replacement stream still decodes (to spaces).
        let start = find_all(&out.bytes, b"stream\n")[0] + 7;
        let mut decoder = flate2::read::ZlibDecoder::new(&out.bytes[start..start + 200]);
        let mut plain = Vec::new();
        decoder.read_to_end(&mut plain).unwrap();
        assert!(plain.iter().all(|b| *b == b' '));
    }

    #[test]
    fn pdf_encrypted_and_object_stream_info_fail_closed() {
        let locked = b"%PDF-1.7\ntrailer\n<< /Encrypt 5 0 R /Info 2 0 R >>\n%%EOF\n";
        assert!(strip_document_metadata(locked).unwrap().is_err());
        let hidden = b"%PDF-1.7\ntrailer\n<< /Info 9 0 R >>\n%%EOF\n";
        assert!(strip_document_metadata(hidden).unwrap().is_err());
    }

    #[test]
    fn pdf_annotation_and_form_metadata_blanked_content_kept() {
        let pdf = b"%PDF-1.7\n\
            1 0 obj\n<< /Type /Page /Annots [4 0 R \
              << /Type /Annot /Subtype /Text /T (Inline Author) \
                 /M (D:20261219000000) /Contents (inline note) >> \
              << /Type /Annot /Subtype /Widget /FT /Tx /T (field_name) \
                 /V (filled value) /TU (secret tooltip) >>] >>\nendobj\n\
            4 0 obj\n<< /Type /Annot /Subtype /Highlight /T (Secret Author) \
              /M (D:20261219000000) /CreationDate (D:20261218000000) \
              /Subj (Secret Subject) /NM (annot-id-42) /State /Accepted \
              /Contents (keep this comment) >>\nendobj\n\
            5 0 obj\n<< /FT /Tx /T (applicant_name) /V (Imran) \
              /TU (type your name) /TM (mapping_secret) >>\nendobj\n\
            6 0 obj\n<< /Type /Filespec /F (attachment.txt) \
              /Desc (secret description) /EF << /F 7 0 R >> >>\nendobj\n\
            7 0 obj\n<< /Type /EmbeddedFile /Params \
              << /Size 3 /CreationDate (D:20261219000000) \
                 /ModDate (D:20261219000000) /CheckSum <DEADBEEF> >> \
              /Length 3 >>\nstream\nabc\nendstream\nendobj\n\
            8 0 obj\n<< /S /JavaScript /JS (app.alert\\('secret'\\)) >>\nendobj\n\
            9 0 obj\n<< /Type /Catalog /AcroForm << /Fields [5 0 R] >> \
              /PieceInfo << /App << /LastModified (D:20261219000000) >> >> \
              /OpenAction 8 0 R >>\nendobj\n%%EOF\n";
        let out = strip_document_metadata(pdf).unwrap().unwrap();
        assert_eq!(out.bytes.len(), pdf.len());
        for secret in [
            &b"Inline Author"[..],
            b"Secret Author",
            b"Secret Subject",
            b"annot-id-42",
            b"secret tooltip",
            b"type your name",
            b"mapping_secret",
            b"secret description",
            b"20261219",
            b"20261218",
            b"DEADBEEF",
            b"app.alert",
            b"Accepted",
        ] {
            assert!(!contains(&out.bytes, secret), "leaked {secret:?}");
        }
        // Content and structure survive: comment text, field
        // names, filled values, attachment name and bytes.
        for kept in [
            &b"inline note"[..],
            b"keep this comment",
            b"field_name",
            b"filled value",
            b"applicant_name",
            b"(Imran)",
            b"attachment.txt",
            b"abc",
        ] {
            assert!(contains(&out.bytes, kept), "lost {kept:?}");
        }
    }

    #[test]
    fn pdf_javascript_stream_neutralised_and_signed_xfa_objstm_refused() {
        let js = b"var secret = 'leak';";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /S /JavaScript /JS 2 0 R >>\nendobj\n");
        pdf.extend_from_slice(format!("2 0 obj\n<< /Length {} >>\nstream\n", js.len()).as_bytes());
        pdf.extend_from_slice(js);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let out = strip_document_metadata(&pdf).unwrap().unwrap();
        assert_eq!(out.bytes.len(), pdf.len());
        assert!(!contains(&out.bytes, b"secret"));

        let signed = b"%PDF-1.7\n1 0 obj\n<< /Type /Sig /ByteRange [0 100 200 300] \
            /Name (Secret Signer) >>\nendobj\n%%EOF\n";
        assert!(strip_document_metadata(signed).unwrap().is_err());
        let xfa = b"%PDF-1.7\n1 0 obj\n<< /AcroForm << /XFA 2 0 R >> >>\nendobj\n%%EOF\n";
        assert!(strip_document_metadata(xfa).unwrap().is_err());
        let hidden = b"%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Length 4 >>\n\
            stream\nxxxx\nendstream\nendobj\n\
            2 0 obj\n<< /Type /Page /Annots [3 0 R] >>\nendobj\n%%EOF\n";
        assert!(strip_document_metadata(hidden).unwrap().is_err());
    }

    fn zip_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let entries: Vec<ZipEntry> = entries
            .iter()
            .map(|(name, data)| ZipEntry {
                name: (*name).to_string(),
                data: data.to_vec(),
                dos_time: 0x4A21,
                dos_date: 0x5C53,
            })
            .collect();
        // write_zip zeroes timestamps; patch one entry's date
        // back to a real value so the stripper has work to do.
        let mut zip = write_zip(&entries);
        zip[12] = 0x21;
        zip[13] = 0x4A;
        zip[14] = 0x53;
        zip[15] = 0x5C;
        zip
    }

    #[test]
    fn ooxml_core_thumbnail_author_and_embedded_exif_stripped() {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x12];
        jpeg.extend_from_slice(b"Exif\0\0GPS-SECRET");
        jpeg.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x11, 0xFF, 0xD9,
        ]);
        let zip = zip_fixture(&[
            ("[Content_Types].xml", b"<Types><Override PartName=\"/docProps/thumbnail.jpeg\"/></Types>"),
            ("_rels/.rels", b"<Relationships><Relationship Id=\"r1\" Target=\"docProps/thumbnail.jpeg\"/><Relationship Id=\"r2\" Target=\"word/document.xml\"/></Relationships>"),
            ("docProps/core.xml", b"<cp:coreProperties><dc:creator>Secret Author</dc:creator></cp:coreProperties>"),
            ("docProps/app.xml", b"<Properties><Company>Secret Co</Company></Properties>"),
            ("docProps/thumbnail.jpeg", &jpeg),
            ("word/document.xml", b"<w:document><w:ins w:author=\"Secret Author\" w:date=\"2026-12-19\"/></w:document>"),
            ("word/media/image1.jpg", &jpeg),
            ("word/printerSettings1.bin", b"Secret Printer"),
        ]);
        let out = strip_document_metadata(&zip).unwrap().unwrap();
        assert_eq!(out.format, Some("ooxml"));
        assert!(!contains(&out.bytes, b"Secret"));
        assert!(!contains(&out.bytes, b"GPS-SECRET"));
        assert!(!contains(&out.bytes, b"thumbnail"));
        assert!(!contains(&out.bytes, b"printerSettings"));
        // Still a readable zip with the document part intact.
        let entries = read_zip(&out.bytes).unwrap();
        assert!(entries.iter().any(|e| e.name == "word/document.xml"));
        assert!(entries.iter().all(|e| e.dos_date == 0x21));
    }

    #[test]
    fn odf_meta_and_thumbnail_stripped_generic_zip_untouched() {
        let zip = zip_fixture(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("META-INF/manifest.xml", b"<manifest/>"),
            ("meta.xml", b"<office:document-meta><office:meta><meta:initial-creator>Secret</meta:initial-creator></office:meta></office:document-meta>"),
            ("Thumbnails/thumbnail.png", b"secret-thumb"),
            ("content.xml", b"<office:document-content/>"),
        ]);
        let out = strip_document_metadata(&zip).unwrap().unwrap();
        assert_eq!(out.format, Some("odf"));
        assert!(!contains(&out.bytes, b"Secret"));
        assert!(!contains(&out.bytes, b"secret-thumb"));
        let entries = read_zip(&out.bytes).unwrap();
        assert_eq!(entries[0].name, "mimetype");

        let generic = zip_fixture(&[("hello.txt", b"hello")]);
        assert!(strip_document_metadata(&generic).is_none());
    }

    #[test]
    fn ole_summary_information_emptied_in_place() {
        // 512-byte sectors: header, FAT(0), directory(1),
        // summary stream(2). Mini cutoff 0 forces regular
        // sectors for the small stream.
        let mut file = vec![0u8; 512 * 4];
        file[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        file[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512
        file[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64 mini
        file[48..52].copy_from_slice(&1u32.to_le_bytes()); // dir sector
        file[56..60].copy_from_slice(&0u32.to_le_bytes()); // mini cutoff
        file[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[76..80].copy_from_slice(&0u32.to_le_bytes()); // FAT sector
        for i in 1..109 {
            file[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }
        // FAT: sector0=FAT, 1=dir(end), 2=summary(end)
        let fat = 512;
        file[fat..fat + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
        file[fat + 4..fat + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        file[fat + 8..fat + 12].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        // Directory: root + summary stream.
        let dir = 1024;
        let write_entry =
            |file: &mut [u8], at: usize, name: &str, kind: u8, start: u32, size: u64| {
                let units: Vec<u16> = name.encode_utf16().collect();
                for (i, unit) in units.iter().enumerate() {
                    file[at + i * 2..at + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
                }
                file[at + 64..at + 66]
                    .copy_from_slice(&u16::try_from((units.len() + 1) * 2).unwrap().to_le_bytes());
                file[at + 66] = kind;
                file[at + 116..at + 120].copy_from_slice(&start.to_le_bytes());
                file[at + 120..at + 128].copy_from_slice(&size.to_le_bytes());
            };
        write_entry(&mut file, dir, "Root Entry", 5, 0xFFFF_FFFF, 0);
        write_entry(&mut file, dir + 128, "\u{5}SummaryInformation", 2, 2, 100);
        file[1536..1536 + 13].copy_from_slice(b"Secret Author");
        let out = strip_document_metadata(&file).unwrap().unwrap();
        assert_eq!(out.format, Some("ole-office"));
        assert_eq!(out.bytes.len(), file.len());
        assert!(!contains(&out.bytes, b"Secret"));
        assert_eq!(out.bytes[1536], 0xFE);
        assert_eq!(out.bytes[1537], 0xFF);
    }
}
