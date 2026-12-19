//! Media bytes over the public DHT mailbox, streaming.
//!
//! Owner direction (2026-12-19, latest): anything sent is
//! seen the moment the receiver comes online, even if the
//! sender has gone offline by then — no server, public
//! BitTorrent DHT (BEP 44) only. That includes the media
//! bytes themselves, not just a pointer: a photo/video/file/
//! voice message deposited here carries its real bytes as
//! AEAD-sealed BEP 44 chunk records (see `crate::dht_mailbox`,
//! chained segment manifests, no payload cap), kept seeded
//! by the storage-check helper until the recipient's
//! tombstone ack or mailbox expiry.
//!
//! Payload shape: a small JSON header (the same facts the
//! live file-header frame carries: transfer/message id,
//! file name, media kind, conversation id, size, BLAKE3,
//! view-once, disappearing expiry, reply/forward markers,
//! sent time), length-prefixed, followed by the raw media
//! bytes. [`MediaMailboxReader`] streams header + file
//! without ever holding the file in RAM;
//! [`read_media_mailbox_header`] parses the prefix from a
//! spool file and reports the byte offset where the media
//! starts, so the receiver hash-verifies and finalizes from
//! disk segment-by-segment. RAM never scales with file size
//! on either side; cost scales linearly with BEP 44 records
//! (~1000 sealed bytes each), which is the honest price of
//! unlimited size on a public DHT — best-effort retention,
//! never a guarantee (see `crate::dht_mailbox`).

use std::io::{self, Read};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Magic prefix of a media-bytes mailbox payload.
pub const MEDIA_MAILBOX_MAGIC: &[u8; 6] = b"AEMBMD";
/// Header JSON length bound: names/kinds are short; a
/// larger prefix is malformed, never a big file (the bytes
/// follow the header, they are not inside it).
pub const MAX_MEDIA_MAILBOX_HEADER_BYTES: usize = 64 * 1024;
/// Media kinds a mailbox deposit may carry (the live
/// transfer kinds; anything else is rejected on ingest).
pub const MEDIA_MAILBOX_KINDS: &[&str] = &[
    "image",
    "video",
    "voice",
    "video-note",
    "video_note",
    "file",
    "gif",
    "sticker",
    "audio",
];

/// Header of a media-bytes mailbox payload: everything the
/// recipient needs to rebuild the message row and verify
/// the bytes that follow, mirroring the live file header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMailboxHeader {
    /// Message/transfer id (dedupe + ack key; must equal
    /// the mailbox manifest's message id).
    pub transfer_id: Uuid,
    /// File name as it travels (already privacy-renamed by
    /// the sender when that setting is on).
    pub file_name: String,
    /// Media kind (`image`, `video`, `voice`, `file`, …).
    pub media_kind: String,
    /// Shared conversation id.
    pub conversation_id: String,
    /// Exact media byte count following the header.
    pub size_bytes: u64,
    /// BLAKE3 of the media bytes, hex.
    pub blake3_hex: String,
    /// View-once photo/video.
    #[serde(default)]
    pub view_once: bool,
    /// Disappearing-message expiry, Unix millis.
    #[serde(default)]
    pub expires_at_millis: Option<u64>,
    /// Reply target message id, when this media replies.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Original sender marker for forwarded media.
    #[serde(default)]
    pub forwarded_from: Option<String>,
    /// When the sender sent it, Unix millis (0 = unknown,
    /// recipient stamps arrival instead).
    #[serde(default)]
    pub sent_millis: u64,
}

impl MediaMailboxHeader {
    /// Structural validation shared by sender and receiver:
    /// known kind, parseable conversation id, 64-hex hash,
    /// non-empty name. Size itself is unlimited.
    ///
    /// # Errors
    /// Human reason when any field is malformed.
    pub fn validate(&self) -> Result<(), String> {
        if !MEDIA_MAILBOX_KINDS.contains(&self.media_kind.as_str()) {
            return Err(format!("unknown media kind {}", self.media_kind));
        }
        if Uuid::parse_str(&self.conversation_id).is_err() {
            return Err("conversation id is not a uuid".to_string());
        }
        if self.file_name.trim().is_empty() {
            return Err("file name is empty".to_string());
        }
        if self.blake3_hex.len() != 64 || !self.blake3_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("blake3 hash is not 64 hex chars".to_string());
        }
        Ok(())
    }

    /// Serialised prefix: magic + u32 header length + JSON.
    ///
    /// # Errors
    /// When the header fails validation or serialisation.
    pub fn prefix(&self) -> io::Result<Vec<u8>> {
        self.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let json =
            serde_json::to_vec(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if json.len() > MAX_MEDIA_MAILBOX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "media mailbox header oversized",
            ));
        }
        let mut prefix = Vec::with_capacity(MEDIA_MAILBOX_MAGIC.len() + 4 + json.len());
        prefix.extend_from_slice(MEDIA_MAILBOX_MAGIC);
        prefix.extend_from_slice(&u32::try_from(json.len()).unwrap_or(u32::MAX).to_be_bytes());
        prefix.extend_from_slice(&json);
        Ok(prefix)
    }

    /// Total mailbox payload length for this header + media.
    #[must_use]
    pub fn payload_len(&self, prefix_len: u64) -> u64 {
        prefix_len.saturating_add(self.size_bytes)
    }
}

/// Streaming reader over header prefix + media source:
/// the deposit publisher pulls segment-sized pieces, the
/// file is read exactly once, one buffer at a time.
pub struct MediaMailboxReader<R: Read> {
    prefix: io::Cursor<Vec<u8>>,
    media: R,
    /// Bytes still owed by the media source (exact size;
    /// a longer source is truncated to the declared size,
    /// a shorter one surfaces as a short read the
    /// publisher's length check rejects).
    remaining: u64,
}

impl<R: Read> MediaMailboxReader<R> {
    /// Build from a validated header + media reader.
    ///
    /// # Errors
    /// When the header fails validation/serialisation.
    pub fn new(header: &MediaMailboxHeader, media: R) -> io::Result<Self> {
        Ok(Self {
            prefix: io::Cursor::new(header.prefix()?),
            media,
            remaining: header.size_bytes,
        })
    }
}

impl<R: Read> Read for MediaMailboxReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let from_prefix = self.prefix.read(buf)?;
        if from_prefix > 0 {
            return Ok(from_prefix);
        }
        if self.remaining == 0 {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = self.media.read(&mut buf[..want])?;
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

/// Parse the header prefix from the start of a spool
/// reader. Returns the header and the offset where the
/// media bytes begin; the caller seeks there and streams
/// the rest to hash/finalize, never buffering the file.
///
/// # Errors
/// Bad magic, oversized/truncated header, invalid fields.
pub fn read_media_mailbox_header<R: Read>(reader: &mut R) -> io::Result<(MediaMailboxHeader, u64)> {
    let mut magic = [0u8; 6];
    reader.read_exact(&mut magic)?;
    if &magic != MEDIA_MAILBOX_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a media mailbox payload",
        ));
    }
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_MEDIA_MAILBOX_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "media mailbox header length out of range",
        ));
    }
    let mut json = vec![0u8; len];
    reader.read_exact(&mut json)?;
    let header: MediaMailboxHeader =
        serde_json::from_slice(&json).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    header
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let offset = (MEDIA_MAILBOX_MAGIC.len() + 4 + len) as u64;
    Ok((header, offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn header(size: u64) -> MediaMailboxHeader {
        MediaMailboxHeader {
            transfer_id: Uuid::from_u128(7),
            file_name: "photo-attachment.jpg".to_string(),
            media_kind: "image".to_string(),
            conversation_id: Uuid::from_u128(9).to_string(),
            size_bytes: size,
            blake3_hex: "a".repeat(64),
            view_once: true,
            expires_at_millis: Some(1_900_000_000_000),
            reply_to: Some(Uuid::from_u128(3).to_string()),
            forwarded_from: None,
            sent_millis: 1_800_000_000_000,
        }
    }

    #[test]
    fn reader_streams_header_then_exact_bytes() {
        let media = vec![7u8; 200_000];
        let mut reader =
            MediaMailboxReader::new(&header(media.len() as u64), Cursor::new(media.clone()))
                .expect("reader");
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).expect("read");
        let (parsed, offset) =
            read_media_mailbox_header(&mut Cursor::new(payload.clone())).expect("parse");
        assert_eq!(parsed, header(media.len() as u64));
        assert_eq!(&payload[offset as usize..], media.as_slice());
        assert_eq!(
            parsed.payload_len(offset),
            payload.len() as u64,
            "payload length is prefix + media, no cap"
        );
    }

    #[test]
    fn reader_truncates_longer_source_to_declared_size() {
        let mut reader = MediaMailboxReader::new(&header(3), Cursor::new(vec![1u8, 2, 3, 4, 5]))
            .expect("reader");
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).expect("read");
        let (_, offset) =
            read_media_mailbox_header(&mut Cursor::new(payload.clone())).expect("parse");
        assert_eq!(&payload[offset as usize..], &[1, 2, 3]);
    }

    #[test]
    fn empty_media_round_trips() {
        let mut reader =
            MediaMailboxReader::new(&header(0), Cursor::new(Vec::<u8>::new())).expect("reader");
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload).expect("read");
        let (parsed, offset) =
            read_media_mailbox_header(&mut Cursor::new(payload.clone())).expect("parse");
        assert_eq!(parsed.size_bytes, 0);
        assert_eq!(offset as usize, payload.len());
    }

    #[test]
    fn malformed_prefixes_are_rejected() {
        assert!(read_media_mailbox_header(&mut Cursor::new(b"nope".to_vec())).is_err());
        let mut bad = MEDIA_MAILBOX_MAGIC.to_vec();
        bad.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_media_mailbox_header(&mut Cursor::new(bad)).is_err());
        let mut unknown_kind = header(1);
        unknown_kind.media_kind = "executable".to_string();
        assert!(unknown_kind.validate().is_err());
        assert!(MediaMailboxReader::new(&unknown_kind, Cursor::new(vec![0u8])).is_err());
    }
}
