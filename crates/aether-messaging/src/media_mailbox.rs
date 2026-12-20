//! 1:1 media bytes via the public DHT mailbox.
//!
//! Owner direction (2026-12-19, latest): anything sent is
//! seen the moment the receiver comes online, even if the
//! sender has gone offline by then — no server, public
//! BitTorrent DHT (BEP 44) only, expiry auto-seed helper
//! keeps copies alive. Payload shape for the media bytes
//! themselves (not a pointer): length-prefixed
//! [`MediaMailboxHeader`] + raw file bytes, streamed both
//! ways so RAM never scales with file size. Generic mailbox
//! ([`crate::dht_mailbox`]) seals/chunks/re-seeds it under
//! `MailboxPayloadKind::MediaBytes`.
//!
//! Honest limits: DHT retention best-effort (churn within
//! hours without republication; keeper runs only while the
//! sender app is online periodically), ~1000 sealed bytes
//! per BEP 44 record (100 MiB ≈ 105k records), sender must
//! keep the local file until ack/expiry for re-seeds.

use std::fmt;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Header prefix bound: shape check vs hostile length
/// prefix, not a file cap (bytes uncapped, chained
/// segment manifests in the mailbox core).
pub const MAX_MEDIA_MAILBOX_HEADER_BYTES: u32 = 64 * 1024;

/// Media kinds a deposit may carry (live transfer kinds).
pub const MEDIA_MAILBOX_KINDS: &[&str] = &[
    "file",
    "image",
    "video",
    "voice",
    "gif",
    "sticker",
    "video_note",
    "video-note",
];

/// Whether `name` is a single safe file-name component:
/// non-empty, at most 255 bytes (the filesystem component
/// limit — a longer name can never finalize, so depositing
/// it would retry forever), no path separators, no leading
/// dot (dotfiles are refused at finalize), no control
/// characters (NUL/newline break paths and logs). The name
/// is peer-controlled text; finalize also basenames it, but
/// a mailbox header must not carry a path at all (privacy:
/// a sender-side path must never travel).
#[must_use]
pub(crate) fn valid_media_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

/// Whether `hash` is canonical BLAKE3 hex: 64 lowercase
/// hex digits. Uppercase is refused because every
/// downstream comparison (keeper verify, finalize) is an
/// exact match against the lowercase `to_hex` form — an
/// uppercase header would deposit bytes that can never
/// verify.
#[must_use]
pub(crate) fn valid_blake3_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `id` parses as a non-nil UUID.
#[must_use]
pub(crate) fn valid_uuid_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|uuid| !uuid.is_nil())
}

/// Header length-prefixed before the raw media bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMailboxHeader {
    /// Transfer id == message id on both sides.
    pub transfer_id: Uuid,
    /// Privacy-renamed file name (never the picked name).
    pub file_name: String,
    /// One of [`MEDIA_MAILBOX_KINDS`].
    pub media_kind: String,
    /// Shared direct conversation id.
    pub conversation_id: String,
    /// Exact byte size of the media that follows.
    pub size_bytes: u64,
    /// BLAKE3 of the media bytes, hex.
    pub blake3_hex: String,
    /// View-once photo/video.
    #[serde(default)]
    pub view_once: bool,
    /// Disappearing-message expiry (millis), if any.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
    /// Caption text, if any. Travels inside the sealed
    /// header stream, never in a DHT manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Reply target message id, if any.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Forward source JSON, when forwarded.
    #[serde(default)]
    pub forwarded_from: Option<String>,
    /// Sender sent time, Unix millis (0 = arrival time).
    #[serde(default)]
    pub sent_millis: u64,
    /// Album position, when this item was sent as part of
    /// a multi-pick album (see `media_album`). Older
    /// builds ignore the field and receive the items as
    /// separate media messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album: Option<crate::media_album::AlbumRef>,
}

impl fmt::Debug for MediaMailboxHeader {
    /// Redacted: file name, caption and forward source are
    /// user content and must never reach a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaMailboxHeader")
            .field("transfer_id", &self.transfer_id)
            .field(
                "file_name",
                &format_args!("[{} bytes redacted]", self.file_name.len()),
            )
            .field("media_kind", &self.media_kind)
            .field("conversation_id", &self.conversation_id)
            .field("size_bytes", &self.size_bytes)
            .field(
                "blake3_hex",
                &format_args!("[{} bytes redacted]", self.blake3_hex.len()),
            )
            .field("view_once", &self.view_once)
            .field("expires_at_millis", &self.expires_at_millis)
            .field(
                "caption",
                &self
                    .caption
                    .as_ref()
                    .map(|caption| format!("[{} bytes redacted]", caption.len())),
            )
            .field("reply_to", &self.reply_to)
            .field(
                "forwarded_from",
                &self
                    .forwarded_from
                    .as_ref()
                    .map(|forwarded| format!("[{} bytes redacted]", forwarded.len())),
            )
            .field("sent_millis", &self.sent_millis)
            .field("album", &self.album)
            .finish()
    }
}

impl MediaMailboxHeader {
    /// Shape validation: kind allowlist, parseable
    /// conversation/reply ids, safe single-component file
    /// name, canonical hash, bounded text fields (each at
    /// most the header bound, so serialising a hostile or
    /// buggy header cannot allocate without limit before
    /// the prefix check runs), parseable forward source,
    /// sane expiry. Media size itself is unbounded.
    ///
    /// # Errors
    /// Human-readable refusal reason.
    pub fn validate(&self) -> Result<(), String> {
        if self.transfer_id.is_nil() {
            return Err("transfer id is nil".into());
        }
        if !MEDIA_MAILBOX_KINDS.contains(&self.media_kind.as_str()) {
            return Err("unknown media kind".into());
        }
        if !valid_uuid_id(&self.conversation_id) {
            return Err("conversation id is not a uuid".into());
        }
        if !valid_media_file_name(&self.file_name) {
            return Err("file name out of shape".into());
        }
        if !valid_blake3_hex(&self.blake3_hex) {
            return Err("blake3 hash out of shape".into());
        }
        if let Some(caption) = &self.caption
            && caption.len() > MAX_MEDIA_MAILBOX_HEADER_BYTES as usize
        {
            return Err("caption too large for mailbox header".into());
        }
        if let Some(reply_to) = &self.reply_to
            && !valid_uuid_id(reply_to)
        {
            return Err("reply target is not a uuid".into());
        }
        if let Some(forwarded_from) = &self.forwarded_from {
            if forwarded_from.len() > MAX_MEDIA_MAILBOX_HEADER_BYTES as usize {
                return Err("forward source too large for mailbox header".into());
            }
            let forward: crate::types::ForwardInfo = serde_json::from_str(forwarded_from)
                .map_err(|_| "forward source is not a forward record".to_string())?;
            if forward.from_peer_id.is_empty()
                || forward.from_peer_id.len() > 256
                || forward.from_peer_id.chars().any(char::is_control)
                || forward.from_name.len() > 4096
                || forward.from_name.chars().any(char::is_control)
            {
                return Err("forward source out of shape".into());
            }
        }
        if let Some(expires_at) = self.expires_at_millis
            && (expires_at == 0 || (self.sent_millis > 0 && expires_at <= self.sent_millis))
        {
            return Err("media expiry out of shape".into());
        }
        if let Some(album) = &self.album {
            album.validate()?;
        }
        Ok(())
    }

    /// Length-prefixed JSON prefix bytes.
    ///
    /// # Errors
    /// Serialisation failure or over-bound header.
    pub fn prefix_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let json =
            serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let len = u32::try_from(json.len())
            .ok()
            .filter(|len| *len <= MAX_MEDIA_MAILBOX_HEADER_BYTES)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "media header too large"))?;
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(&json);
        Ok(out)
    }
}

/// Sender outbox source: local path + header only, never
/// bytes. Keeper re-opens/re-verifies this file to re-seed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxMediaSource {
    /// Local file the bytes stream from.
    pub local_path: String,
    /// Header deposited ahead of the bytes.
    pub header: MediaMailboxHeader,
}

impl fmt::Debug for MailboxMediaSource {
    /// Redacted: the local path is sender-device layout
    /// (user name, app dirs) and must never reach a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxMediaSource")
            .field(
                "local_path",
                &format_args!("[{} bytes redacted]", self.local_path.len()),
            )
            .field("header", &self.header)
            .finish()
    }
}

/// Open `path` only when it is a regular file of exactly
/// `size_bytes`. The metadata check runs *before* the
/// open: opening a FIFO blocks until a writer appears and
/// opening a device such as `/dev/zero` never ends, so a
/// persisted source pointing at either (corrupt store,
/// restored backup) must fail fast instead of hanging the
/// keeper or hashing forever. The opened file is
/// re-checked so a swap between the two calls is caught
/// by size/type; content is the caller's hash check.
fn open_exact_regular_file(path: &str, size_bytes: u64) -> io::Result<std::fs::File> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() != size_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media source is not a regular file of the promised size",
        ));
    }
    let file = std::fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != size_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media source changed while opening",
        ));
    }
    Ok(file)
}

/// Streaming reader: prefix, then exactly `size_bytes`.
pub struct MediaMailboxReader {
    prefix: Cursor<Vec<u8>>,
    file: io::Take<std::fs::File>,
    /// Media bytes still owed; EOF before this reaches
    /// zero is an error, never a truncated deposit.
    remaining: u64,
}

impl MediaMailboxReader {
    /// Open `source.local_path` for deposit/re-seed. The
    /// opened file is hash-verified on the same handle
    /// that will stream, then rewound: a verify-by-path
    /// followed by a separate open would let a swapped
    /// same-size file deposit wrong bytes under the
    /// header's hash (receiver finalize then fails until
    /// expiry). A rename-swap after this open cannot
    /// affect the handle; in-place truncation mid-stream
    /// surfaces as a read error instead of a short
    /// deposit.
    ///
    /// # Errors
    /// Header validation/serialisation, open failure, or
    /// the file not matching the header size + BLAKE3.
    pub fn open(source: &MailboxMediaSource) -> io::Result<Self> {
        source
            .header
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut file = open_exact_regular_file(&source.local_path, source.header.size_bytes)?;
        let mut hasher = blake3::Hasher::new();
        let copied = io::copy(&mut (&file).take(source.header.size_bytes), &mut hasher)?;
        if copied != source.header.size_bytes
            || hasher.finalize().to_hex().as_str() != source.header.blake3_hex
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "media source does not match header hash",
            ));
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            prefix: Cursor::new(source.header.prefix_bytes()?),
            file: file.take(source.header.size_bytes),
            remaining: source.header.size_bytes,
        })
    }
}

impl Read for MediaMailboxReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let read = self.prefix.read(buf)?;
        if read > 0 {
            return Ok(read);
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        let read = self.file.read(buf)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "media source shrank while streaming",
            ));
        }
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

/// Parse header prefix from a fetched spool; returns
/// header + offset where media bytes begin. The spool
/// must hold exactly `offset + size_bytes` bytes — no
/// truncated media, no trailing smuggled bytes — checked
/// here so no caller can forget it (callers still check
/// against the manifest payload length).
///
/// # Errors
/// Truncated/over-bound prefix, malformed JSON, invalid
/// header, or spool length disagreeing with the header.
pub fn read_media_mailbox_header(
    spool: &mut std::fs::File,
) -> io::Result<(MediaMailboxHeader, u64)> {
    spool.seek(SeekFrom::Start(0))?;
    let mut len_bytes = [0_u8; 4];
    spool.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes);
    if len == 0 || len > MAX_MEDIA_MAILBOX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media header length out of bound",
        ));
    }
    let mut json = vec![0_u8; len as usize];
    spool.read_exact(&mut json)?;
    let header: MediaMailboxHeader =
        serde_json::from_slice(&json).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    header
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let offset = 4 + u64::from(len);
    let spool_len = spool.metadata()?.len();
    if offset.checked_add(header.size_bytes) != Some(spool_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media spool length disagrees with header",
        ));
    }
    Ok((header, offset))
}

/// Streaming size + BLAKE3 verification of the promised
/// local file. Keeper runs this before every re-seed; a
/// deleted/changed file fails honestly.
#[must_use]
pub fn verify_media_source(source: &MailboxMediaSource) -> bool {
    if source.header.validate().is_err() {
        return false;
    }
    let Ok(file) = open_exact_regular_file(&source.local_path, source.header.size_bytes) else {
        return false;
    };
    let mut hasher = blake3::Hasher::new();
    // Hash at most the promised bytes: a file growing
    // under the keeper must fail, never hash without end.
    let Ok(copied) = io::copy(&mut file.take(source.header.size_bytes), &mut hasher) else {
        return false;
    };
    copied == source.header.size_bytes
        && hasher.finalize().to_hex().as_str() == source.header.blake3_hex
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(size: u64, hash: &str) -> MediaMailboxHeader {
        MediaMailboxHeader {
            transfer_id: Uuid::from_u128(7),
            file_name: "photo-abc.jpg".into(),
            media_kind: "image".into(),
            conversation_id: Uuid::from_u128(9).to_string(),
            size_bytes: size,
            blake3_hex: hash.into(),
            view_once: false,
            expires_at_millis: None,
            caption: Some("caption".into()),
            reply_to: None,
            forwarded_from: None,
            sent_millis: 123,
            album: None,
        }
    }

    struct TempFile(std::path::PathBuf);
    impl TempFile {
        fn new(bytes: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!(
                "aether-media-mailbox-{}-{}.bin",
                std::process::id(),
                Uuid::now_v7()
            ));
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }
        fn shown(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn reader_streams_prefix_then_exact_bytes() {
        let bytes = vec![42_u8; 300_000];
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let file = TempFile::new(&bytes);
        let source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(bytes.len() as u64, &hash),
        };
        assert!(verify_media_source(&source));
        let mut reader = MediaMailboxReader::open(&source).unwrap();
        let mut spool_bytes = Vec::new();
        reader.read_to_end(&mut spool_bytes).unwrap();
        let spool_file = TempFile::new(&spool_bytes);
        let mut spool = std::fs::File::open(&spool_file.0).unwrap();
        let (parsed, offset) = read_media_mailbox_header(&mut spool).unwrap();
        assert_eq!(parsed, source.header);
        assert_eq!(offset + parsed.size_bytes, spool_bytes.len() as u64);
        spool.seek(SeekFrom::Start(offset)).unwrap();
        let mut media = Vec::new();
        spool.read_to_end(&mut media).unwrap();
        assert_eq!(media, bytes);
    }

    #[test]
    fn changed_or_missing_file_fails_verification() {
        let bytes = b"hello media";
        let hash = blake3::hash(bytes).to_hex().to_string();
        let file = TempFile::new(bytes);
        let mut source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(bytes.len() as u64, &hash),
        };
        assert!(verify_media_source(&source));
        std::fs::write(&file.0, b"hello MEDIA").unwrap();
        assert!(!verify_media_source(&source));
        std::fs::write(&file.0, b"short").unwrap();
        assert!(!verify_media_source(&source));
        source.local_path = format!("{}.gone", file.shown());
        assert!(!verify_media_source(&source));
    }

    #[test]
    fn empty_media_and_malformed_prefixes() {
        let hash = blake3::hash(&[]).to_hex().to_string();
        let file = TempFile::new(&[]);
        let source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(0, &hash),
        };
        assert!(verify_media_source(&source));
        let mut reader = MediaMailboxReader::open(&source).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        let spool_file = TempFile::new(&out);
        let mut spool = std::fs::File::open(&spool_file.0).unwrap();
        let (parsed, offset) = read_media_mailbox_header(&mut spool).unwrap();
        assert_eq!(parsed.size_bytes, 0);
        assert_eq!(offset, out.len() as u64);
        let bad = TempFile::new(&u32::MAX.to_be_bytes());
        let mut bad_file = std::fs::File::open(&bad.0).unwrap();
        assert!(read_media_mailbox_header(&mut bad_file).is_err());
        let mut bad_header = header(0, &hash);
        bad_header.media_kind = "executable".into();
        assert!(bad_header.validate().is_err());
        let json = serde_json::to_vec(&bad_header).unwrap();
        let mut prefix = u32::try_from(json.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes()
            .to_vec();
        prefix.extend_from_slice(&json);
        let bad2 = TempFile::new(&prefix);
        let mut declared = std::fs::File::open(&bad2.0).unwrap();
        assert!(read_media_mailbox_header(&mut declared).is_err());
        let bad3 = TempFile::new(&[0, 0, 0, 10, b'{']);
        let mut cutoff = std::fs::File::open(&bad3.0).unwrap();
        assert!(read_media_mailbox_header(&mut cutoff).is_err());
    }

    #[test]
    fn hostile_header_shapes_are_refused() {
        let hash = blake3::hash(b"x").to_hex().to_string();
        let good = header(1, &hash);
        assert!(good.validate().is_ok());
        let mutators: [fn(&mut MediaMailboxHeader); 11] = [
            |h: &mut MediaMailboxHeader| h.transfer_id = Uuid::nil(),
            |h: &mut MediaMailboxHeader| h.file_name = "../store-key.bin".into(),
            |h: &mut MediaMailboxHeader| h.file_name = "a/b.jpg".into(),
            |h: &mut MediaMailboxHeader| h.file_name = ".hidden.jpg".into(),
            |h: &mut MediaMailboxHeader| h.file_name = "x".repeat(256),
            |h: &mut MediaMailboxHeader| h.file_name = "a\nb.jpg".into(),
            |h: &mut MediaMailboxHeader| h.blake3_hex = "A".repeat(64),
            |h: &mut MediaMailboxHeader| h.reply_to = Some("not-a-uuid".into()),
            |h: &mut MediaMailboxHeader| h.forwarded_from = Some("{\"x\":1}".into()),
            |h: &mut MediaMailboxHeader| {
                h.caption = Some("c".repeat(MAX_MEDIA_MAILBOX_HEADER_BYTES as usize + 1));
            },
            |h: &mut MediaMailboxHeader| h.expires_at_millis = Some(h.sent_millis),
        ];
        for mutate in mutators {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(bad.prefix_bytes().is_err(), "{bad:?}");
        }
        // Debug never carries user content or local paths.
        let shown = format!("{good:?}");
        assert!(
            !shown.contains("caption\"") && shown.contains("redacted"),
            "{shown}"
        );
    }

    #[test]
    fn reader_and_verify_refuse_wrong_size_and_non_files() {
        let bytes = b"hello media";
        let hash = blake3::hash(bytes).to_hex().to_string();
        let file = TempFile::new(bytes);
        // Header promises more than the file holds: the
        // reader must refuse, not stream a truncated
        // deposit the receiver can never verify.
        let mut source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(bytes.len() as u64 + 1, &hash),
        };
        assert!(MediaMailboxReader::open(&source).is_err());
        assert!(!verify_media_source(&source));
        // A directory is not media, even at size 0 with
        // the empty hash (devices/FIFOs take this path too
        // and must fail before any blocking open).
        source.local_path = std::env::temp_dir().to_string_lossy().into_owned();
        source.header = header(0, &blake3::hash(&[]).to_hex());
        assert!(MediaMailboxReader::open(&source).is_err());
        assert!(!verify_media_source(&source));
        let shown = format!("{source:?}");
        assert!(shown.contains("redacted"), "{shown}");
    }

    #[test]
    fn reader_open_verifies_hash_and_shrink_errors() {
        let bytes = b"hello media";
        let hash = blake3::hash(bytes).to_hex().to_string();
        let file = TempFile::new(bytes);
        // Same size, wrong bytes: open itself refuses, so
        // no caller can stream unverified bytes by
        // skipping a separate verify step (or racing it).
        let mut source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(bytes.len() as u64, &blake3::hash(b"hello MEDIA").to_hex()),
        };
        assert!(MediaMailboxReader::open(&source).is_err());
        source.header = header(bytes.len() as u64, &hash);
        let mut reader = MediaMailboxReader::open(&source).unwrap();
        // Truncation after open: read errors instead of
        // silently ending the deposit short.
        std::fs::write(&file.0, b"hi").unwrap();
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
    }

    #[test]
    fn spool_with_trailing_bytes_is_refused() {
        let bytes = b"abc";
        let hash = blake3::hash(bytes).to_hex().to_string();
        let file = TempFile::new(bytes);
        let source = MailboxMediaSource {
            local_path: file.shown(),
            header: header(bytes.len() as u64, &hash),
        };
        let mut reader = MediaMailboxReader::open(&source).unwrap();
        let mut spool_bytes = Vec::new();
        reader.read_to_end(&mut spool_bytes).unwrap();
        spool_bytes.push(0);
        let spool_file = TempFile::new(&spool_bytes);
        let mut spool = std::fs::File::open(&spool_file.0).unwrap();
        assert!(read_media_mailbox_header(&mut spool).is_err());
    }
}
