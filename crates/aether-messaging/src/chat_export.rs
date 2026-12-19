//! Privacy-preserving plain-text chat export.
//!
//! A chat export is deliberately *not* a backup: it is a
//! human-readable transcript the user explicitly saves or
//! shares, so the format is designed around what must never
//! ride along by accident:
//!
//! - no peer, conversation, message or media identifiers;
//! - no local paths, content hashes or original file names;
//! - no attachment bytes unless the user explicitly opts
//!   into a media bundle, in which case attachments ride
//!   in a ZIP under generic ordinal names and the
//!   transcript references those names;
//! - no poll voter identities (aggregate counts only);
//! - deleted, view-once and disappearing-message content is
//!   omitted even if a local row has not been swept yet, so
//!   an export cannot silently defeat those promises.
//!
//! The caller prepares display names and already-redacted
//! message bodies; this module owns the on-disk format and
//! the final sanitisation. Every message starts with a
//! bracketed ordinal and UTC timestamp. Continuation lines
//! are indented, and names/titles are flattened, so message
//! text cannot forge another transcript entry. Bidi and
//! other invisible formatting controls are removed from
//! every field for the same reason.

use std::io::Write;

use crate::call_history::utc_iso_millis;

/// Format tag written in the transcript header.
pub const CHAT_EXPORT_FORMAT: &str = "aether-chat-export";
/// Format version written by this build.
pub const CHAT_EXPORT_VERSION: u32 = 1;

/// Why a message body was withheld from an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatExportOmission {
    /// Delete-for-everyone tombstone.
    Deleted,
    /// View-once media/message.
    ViewOnce,
    /// Disappearing message (whether or not its deadline
    /// has already passed).
    Disappearing,
}

impl ChatExportOmission {
    fn label(self) -> &'static str {
        match self {
            Self::Deleted => "deleted message omitted",
            Self::ViewOnce => "view-once message omitted",
            Self::Disappearing => "disappearing message omitted",
        }
    }
}

/// Attachment description safe for a transcript. There is
/// deliberately no file-name, path, hash or identifier
/// field: those are exactly the metadata an export must
/// not leak.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatExportAttachment {
    /// Media kind (`image`, `video`, `voice`, `file`, …).
    pub kind: String,
    /// MIME type, when known.
    pub mime_type: Option<String>,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Generic bundle entry name (`media/000001-image.jpg`)
    /// when the user opted into a media bundle and this
    /// attachment is included. The writer only prints names
    /// matching that safe shape; anything else is treated
    /// as not included, so a caller bug cannot smuggle an
    /// original file name or path into the transcript.
    pub bundle_name: Option<String>,
}

/// Aggregate poll result. Voter identities never enter the
/// export structure, so they cannot be written by mistake.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatExportPoll {
    /// Poll question.
    pub question: String,
    /// `(option, vote count)` pairs in display order.
    pub options: Vec<(String, usize)>,
    /// Whether several options could be selected.
    pub multiple_choice: bool,
    /// Whether voting is closed.
    pub closed: bool,
}

/// One prepared transcript entry. `body` must already be
/// empty when `omission` is set; the writer also refuses
/// to print a body for an omitted entry, as defence in
/// depth against a caller bug.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatExportMessage {
    /// Sender display name resolved by the caller. Unknown
    /// participants should use a generic label, never an
    /// identifier prefix.
    pub sender: String,
    /// Stored message kind.
    pub kind: String,
    /// Unix millis when sent.
    pub sent_millis: u64,
    /// Exportable body/caption. Ignored when omitted.
    pub body: String,
    /// Ordinal (1-based) of the replied-to export entry,
    /// when it is part of this transcript.
    pub reply_to_ordinal: Option<usize>,
    /// Whether the message is pinned in the conversation.
    pub pinned: bool,
    /// Unix millis of the last edit, when edited.
    pub edited_millis: Option<u64>,
    /// Original sender display name for a forward. The
    /// caller must not put a peer id here.
    pub forwarded_from: Option<String>,
    /// Unix millis the forwarded original was sent.
    pub forwarded_sent_millis: Option<u64>,
    /// Safe attachment description, when present.
    pub attachment: Option<ChatExportAttachment>,
    /// Aggregate poll, when this entry is a poll.
    pub poll: Option<ChatExportPoll>,
    /// Reactions as `(display name, emoji)` pairs.
    pub reactions: Vec<(String, String)>,
    /// Content-withholding reason, when applicable.
    pub omission: Option<ChatExportOmission>,
}

/// Transcript header data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatExportHeader {
    /// Conversation display title.
    pub title: String,
    /// Conversation kind (`direct`, `group`, `channel`,
    /// or `saved`).
    pub kind: String,
    /// Unix millis when the export was created.
    pub exported_millis: u64,
    /// Whether this transcript ships inside a media bundle
    /// ZIP the user explicitly opted into. Changes only the
    /// header privacy statement; per-attachment inclusion
    /// is decided by `bundle_name`.
    pub include_media: bool,
}

/// What an export wrote, for an honest status line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChatExportStats {
    /// Transcript entries written.
    pub messages: usize,
    /// Entries whose content was withheld.
    pub omitted: usize,
    /// Attachments referenced as included in a media bundle.
    pub attachments_included: usize,
    /// Total bytes written, BOM included.
    pub bytes: u64,
}

/// Remove invisible formatting controls that could reorder
/// or disguise transcript text. Ordinary whitespace and
/// Bengali combining marks are preserved.
fn strip_invisible_controls(value: &str) -> String {
    value
        .chars()
        .filter(|ch| {
            !matches!(
                ch,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{feff}'
            )
        })
        .collect()
}

/// Flatten a header/name field to one printable line.
fn one_line(value: &str) -> String {
    let stripped = strip_invisible_controls(value);
    let mut out = String::with_capacity(stripped.len());
    let mut last_was_space = false;
    for ch in stripped.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
            }
            last_was_space = true;
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    out.trim().to_string()
}

/// Write a body with every continuation line indented, so
/// embedded newlines cannot forge a `[#n] time sender:`
/// transcript entry.
fn write_indented<W: Write>(writer: &mut W, body: &str) -> std::io::Result<u64> {
    let body = strip_invisible_controls(body).replace('\r', "");
    let mut bytes = 0_u64;
    for (index, line) in body.split('\n').enumerate() {
        if index > 0 {
            writer.write_all(b"\n    ")?;
            bytes += 5;
        }
        // Tabs are preserved inside a line; other C0/C1
        // controls become spaces rather than terminal or
        // parser instructions in the exported file.
        let clean: String = line
            .chars()
            .map(|ch| {
                if ch == '\t' || !ch.is_control() {
                    ch
                } else {
                    ' '
                }
            })
            .collect();
        writer.write_all(clean.as_bytes())?;
        bytes += clean.len() as u64;
    }
    Ok(bytes)
}

fn write_line<W: Write>(writer: &mut W, line: &str) -> std::io::Result<u64> {
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    Ok(line.len() as u64 + 1)
}

/// Stream a privacy-preserving UTF-8 transcript.
///
/// The file starts with a BOM so Windows text editors and
/// spreadsheet-adjacent tools render Bengali correctly.
/// It is plaintext by design: the caller must warn the
/// user before saving/sharing. An empty iterator writes
/// only the header and an explicit empty-history line;
/// the app refuses to create a file for an empty chat.
///
/// # Errors
///
/// Returns the writer's IO error if writing or flushing
/// fails.
#[expect(clippy::too_many_lines)]
pub fn write_chat_export<W: Write>(
    header: &ChatExportHeader,
    messages: impl IntoIterator<Item = ChatExportMessage>,
    writer: &mut W,
) -> std::io::Result<ChatExportStats> {
    let mut stats = ChatExportStats::default();
    let title = one_line(&header.title);
    let title = if title.is_empty() {
        "Untitled chat".to_string()
    } else {
        title
    };
    let kind = one_line(&header.kind);
    let kind = if kind.is_empty() {
        "chat".to_string()
    } else {
        kind
    };

    stats.bytes += write_line(
        writer,
        &format!("\u{feff}{CHAT_EXPORT_FORMAT} v{CHAT_EXPORT_VERSION}"),
    )?;
    stats.bytes += write_line(writer, &format!("Chat: {title}"))?;
    stats.bytes += write_line(writer, &format!("Type: {kind}"))?;
    stats.bytes += write_line(
        writer,
        &format!("Exported: {}", utc_iso_millis(header.exported_millis)),
    )?;
    stats.bytes += write_line(
        writer,
        if header.include_media {
            "Privacy: plaintext transcript with a media bundle you opted into. Attachments are included under generic names in the media folder; identifiers, original file names, paths and hashes are excluded. Deleted, view-once and disappearing content is omitted."
        } else {
            "Privacy: plaintext transcript. Identifiers, file names, paths, hashes and attachment bytes are excluded. Deleted, view-once and disappearing content is omitted."
        },
    )?;
    stats.bytes += write_line(writer, "")?;

    for (index, message) in messages.into_iter().enumerate() {
        let ordinal = index + 1;
        stats.messages += 1;
        if message.omission.is_some() {
            stats.omitted += 1;
        }
        let sender = one_line(&message.sender);
        let sender = if sender.is_empty() {
            "Unknown participant".to_string()
        } else {
            sender
        };
        let kind = one_line(&message.kind);
        let mut prefix = format!(
            "[#{ordinal}] {} {sender}",
            utc_iso_millis(message.sent_millis)
        );
        if !kind.is_empty() && kind != "text" && kind != "reply" {
            prefix.push_str(" (");
            prefix.push_str(&kind);
            prefix.push(')');
        }
        prefix.push(':');
        stats.bytes += write_line(writer, &prefix)?;

        if let Some(reply_to) = message.reply_to_ordinal.filter(|reply| *reply > 0) {
            stats.bytes += write_line(writer, &format!("    Reply to #{reply_to}"))?;
        }
        if message.pinned {
            stats.bytes += write_line(writer, "    Pinned")?;
        }
        if let Some(forwarded_from) = message.forwarded_from.as_deref().map(one_line)
            && !forwarded_from.is_empty()
        {
            let original = message
                .forwarded_sent_millis
                .map_or_else(String::new, |millis| {
                    format!(" at {}", utc_iso_millis(millis))
                });
            stats.bytes += write_line(
                writer,
                &format!("    Forwarded from {forwarded_from}{original}"),
            )?;
        }
        if let Some(edited) = message.edited_millis {
            stats.bytes += write_line(writer, &format!("    Edited: {}", utc_iso_millis(edited)))?;
        }

        if let Some(omission) = message.omission {
            // Never fall through to body/attachment/poll:
            // the omission is the privacy boundary.
            stats.bytes += write_line(writer, &format!("    [{}]", omission.label()))?;
        } else if let Some(poll) = &message.poll {
            let question = one_line(&poll.question);
            stats.bytes += write_line(writer, &format!("    Poll: {question}"))?;
            for (option, votes) in &poll.options {
                stats.bytes += write_line(writer, &format!("    - {}: {votes}", one_line(option)))?;
            }
            let mut poll_state = Vec::new();
            if poll.multiple_choice {
                poll_state.push("multiple choice");
            }
            poll_state.push(if poll.closed { "closed" } else { "open" });
            stats.bytes += write_line(
                writer,
                &format!("    Poll state: {}", poll_state.join(", ")),
            )?;
            if !message.body.trim().is_empty() && one_line(&message.body) != question {
                writer.write_all(b"    ")?;
                stats.bytes += 4;
                stats.bytes += write_indented(writer, &message.body)?;
                stats.bytes += write_line(writer, "")?;
            }
        } else {
            if !message.body.is_empty() {
                writer.write_all(b"    ")?;
                stats.bytes += 4;
                stats.bytes += write_indented(writer, &message.body)?;
                stats.bytes += write_line(writer, "")?;
            }
            if let Some(attachment) = &message.attachment {
                let attachment_kind = one_line(&attachment.kind);
                let attachment_kind = if attachment_kind.is_empty() {
                    "file".to_string()
                } else {
                    attachment_kind
                };
                let mime = attachment
                    .mime_type
                    .as_deref()
                    .map(one_line)
                    .filter(|mime| !mime.is_empty())
                    .map_or_else(String::new, |mime| format!(", {mime}"));
                match attachment
                    .bundle_name
                    .as_deref()
                    .filter(|name| is_safe_bundle_name(name))
                {
                    Some(bundle_name) => {
                        stats.attachments_included += 1;
                        stats.bytes += write_line(
                            writer,
                            &format!(
                                "    [Attachment: {bundle_name} ({attachment_kind}{mime}, {} bytes)]",
                                attachment.size_bytes
                            ),
                        )?;
                    }
                    None => {
                        stats.bytes += write_line(
                            writer,
                            &format!(
                                "    [Attachment not included: {attachment_kind}{mime}, {} bytes]",
                                attachment.size_bytes
                            ),
                        )?;
                    }
                }
            } else if message.body.is_empty() {
                stats.bytes += write_line(writer, "    [No exportable content]")?;
            }
        }

        if message.omission.is_none() && !message.reactions.is_empty() {
            let reactions: Vec<String> = message
                .reactions
                .iter()
                .filter_map(|(name, emoji)| {
                    let emoji = one_line(emoji);
                    if emoji.is_empty() {
                        return None;
                    }
                    let name = one_line(name);
                    let name = if name.is_empty() {
                        "Unknown participant".to_string()
                    } else {
                        name
                    };
                    Some(format!("{emoji} {name}"))
                })
                .collect();
            if !reactions.is_empty() {
                stats.bytes +=
                    write_line(writer, &format!("    Reactions: {}", reactions.join(", ")))?;
            }
        }
        stats.bytes += write_line(writer, "")?;
    }

    if stats.messages == 0 {
        stats.bytes += write_line(writer, "No messages in this chat.")?;
    }
    Ok(stats)
}

/// A bundle entry name is safe to print and to write into
/// a ZIP only in the generic shape the app generates:
/// `media/<ordinal>-<kind>[.<ext>]` with a conservative
/// character set. Original file names, paths and traversal
/// can never match.
#[must_use]
pub fn is_safe_bundle_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("media/") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 128
        && !rest.starts_with('.')
        && !rest.contains("..")
        && rest
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// Any ZIP entry name this writer accepts: a relative,
/// conservative path with no traversal, drive, backslash
/// or control characters.
fn is_safe_zip_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1024
        && !name.starts_with('/')
        && !name.ends_with('/')
        && name.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        })
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0_u32; 256];
    let mut index = 0_u32;
    while index < 256 {
        let mut crc = index;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index as usize] = crc;
        index += 1;
    }
    table
};

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

struct ZipCentralEntry {
    name: String,
    crc: u32,
    size: u64,
    offset: u64,
}

/// Streaming stored-entry ZIP writer for the opt-in media
/// bundle. Entries are stored uncompressed (media is
/// already compressed; recompressing gigabytes on a phone
/// would burn battery for little gain) and streamed
/// through a fixed buffer with a data descriptor, so file
/// size and entry count are unbounded — ZIP64 records are
/// written when sizes, offsets or counts require them.
/// Entry timestamps are fixed at the ZIP epoch
/// (1980-01-01) so the bundle leaks no file times, and
/// permissions are `0600`.
pub struct ChatExportZipWriter<W: Write> {
    writer: W,
    offset: u64,
    entries: Vec<ZipCentralEntry>,
}

impl<W: Write> ChatExportZipWriter<W> {
    /// Start a bundle on `writer`.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            offset: 0,
            entries: Vec::new(),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(bytes)?;
        self.offset += bytes.len() as u64;
        Ok(())
    }

    /// Stream one entry from `reader`; returns its size.
    /// Refuses unsafe or duplicate names.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidInput` IO error for an unsafe or
    /// duplicate entry name, or the reader's/writer's IO
    /// error if streaming the entry fails.
    pub fn add_reader(
        &mut self,
        name: &str,
        reader: &mut impl std::io::Read,
    ) -> std::io::Result<u64> {
        if !is_safe_zip_entry_name(name) || self.entries.iter().any(|entry| entry.name == name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsafe or duplicate bundle entry name",
            ));
        }
        let entry_offset = self.offset;
        // Local header: version 45 (ZIP64), data-descriptor
        // + UTF-8 flags, stored method, DOS epoch date
        // (1980-01-01), CRC/sizes in the descriptor, ZIP64
        // extra with zero placeholders.
        let mut header = Vec::with_capacity(30 + name.len() + 20);
        header.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
        header.extend_from_slice(&45_u16.to_le_bytes());
        header.extend_from_slice(&0x0808_u16.to_le_bytes());
        header.extend_from_slice(&0_u16.to_le_bytes());
        header.extend_from_slice(&0_u16.to_le_bytes());
        header.extend_from_slice(&0x21_u16.to_le_bytes());
        header.extend_from_slice(&0_u32.to_le_bytes());
        header.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        header.extend_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        header.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        header.extend_from_slice(&20_u16.to_le_bytes());
        header.extend_from_slice(name.as_bytes());
        header.extend_from_slice(&0x0001_u16.to_le_bytes());
        header.extend_from_slice(&16_u16.to_le_bytes());
        header.extend_from_slice(&0_u64.to_le_bytes());
        header.extend_from_slice(&0_u64.to_le_bytes());
        self.write_all(&header)?;

        let mut crc = 0xFFFF_FFFF_u32;
        let mut size = 0_u64;
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            crc = crc32_update(crc, &buffer[..read]);
            size += read as u64;
            self.write_all(&buffer[..read])?;
        }
        let crc = !crc;
        // ZIP64 data descriptor: signature, CRC, compressed
        // and uncompressed sizes as u64.
        let mut descriptor = Vec::with_capacity(24);
        descriptor.extend_from_slice(&0x0807_4B50_u32.to_le_bytes());
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&size.to_le_bytes());
        descriptor.extend_from_slice(&size.to_le_bytes());
        self.write_all(&descriptor)?;
        self.entries.push(ZipCentralEntry {
            name: name.to_string(),
            crc,
            size,
            offset: entry_offset,
        });
        Ok(size)
    }

    /// Stream one in-memory entry; returns its size.
    ///
    /// # Errors
    ///
    /// Same refusals and IO errors as
    /// [`ChatExportZipWriter::add_reader`].
    pub fn add_bytes(&mut self, name: &str, bytes: &[u8]) -> std::io::Result<u64> {
        self.add_reader(name, &mut std::io::Cursor::new(bytes))
    }

    /// Write the central directory (ZIP64 end records when
    /// required) and flush. Returns the writer and total
    /// bundle bytes.
    ///
    /// # Errors
    ///
    /// Returns the writer's IO error if writing the
    /// central directory or flushing fails.
    #[expect(clippy::too_many_lines)]
    pub fn finish(mut self) -> std::io::Result<(W, u64)> {
        let central_offset = self.offset;
        // Take entries out so `write_all` can borrow self.
        let entries = std::mem::take(&mut self.entries);
        for entry in &entries {
            let zip64_size = entry.size >= 0xFFFF_FFFF;
            let zip64_offset = entry.offset >= 0xFFFF_FFFF;
            let extra_len = if zip64_size || zip64_offset {
                4 + if zip64_size { 16 } else { 0 } + if zip64_offset { 8 } else { 0 }
            } else {
                0
            };
            let mut record = Vec::with_capacity(46 + entry.name.len() + extra_len);
            record.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
            record.extend_from_slice(&((3_u16 << 8) | 0x2D).to_le_bytes());
            record.extend_from_slice(&45_u16.to_le_bytes());
            record.extend_from_slice(&0x0808_u16.to_le_bytes());
            record.extend_from_slice(&0_u16.to_le_bytes());
            record.extend_from_slice(&0_u16.to_le_bytes());
            record.extend_from_slice(&0x21_u16.to_le_bytes());
            record.extend_from_slice(&entry.crc.to_le_bytes());
            let size_field = if zip64_size {
                0xFFFF_FFFF
            } else {
                u32::try_from(entry.size).unwrap_or(u32::MAX)
            };
            record.extend_from_slice(&size_field.to_le_bytes());
            record.extend_from_slice(&size_field.to_le_bytes());
            record.extend_from_slice(
                &u16::try_from(entry.name.len())
                    .unwrap_or(u16::MAX)
                    .to_le_bytes(),
            );
            record.extend_from_slice(&u16::try_from(extra_len).unwrap_or(u16::MAX).to_le_bytes());
            record.extend_from_slice(&0_u16.to_le_bytes());
            record.extend_from_slice(&0_u16.to_le_bytes());
            record.extend_from_slice(&0_u16.to_le_bytes());
            record.extend_from_slice(&(0o100_600_u32 << 16).to_le_bytes());
            let offset_field = if zip64_offset {
                0xFFFF_FFFF
            } else {
                u32::try_from(entry.offset).unwrap_or(u32::MAX)
            };
            record.extend_from_slice(&offset_field.to_le_bytes());
            record.extend_from_slice(entry.name.as_bytes());
            if extra_len > 0 {
                record.extend_from_slice(&0x0001_u16.to_le_bytes());
                record.extend_from_slice(
                    &u16::try_from(extra_len - 4)
                        .unwrap_or(u16::MAX)
                        .to_le_bytes(),
                );
                if zip64_size {
                    record.extend_from_slice(&entry.size.to_le_bytes());
                    record.extend_from_slice(&entry.size.to_le_bytes());
                }
                if zip64_offset {
                    record.extend_from_slice(&entry.offset.to_le_bytes());
                }
            }
            self.write_all(&record)?;
        }
        let central_size = self.offset - central_offset;
        let count = entries.len() as u64;
        let needs_zip64 =
            count >= 0xFFFF || central_offset >= 0xFFFF_FFFF || central_size >= 0xFFFF_FFFF;
        if needs_zip64 {
            let zip64_offset = self.offset;
            let mut record = Vec::with_capacity(56);
            record.extend_from_slice(&0x0606_4B50_u32.to_le_bytes());
            record.extend_from_slice(&44_u64.to_le_bytes());
            record.extend_from_slice(&((3_u16 << 8) | 0x2D).to_le_bytes());
            record.extend_from_slice(&45_u16.to_le_bytes());
            record.extend_from_slice(&0_u32.to_le_bytes());
            record.extend_from_slice(&0_u32.to_le_bytes());
            record.extend_from_slice(&count.to_le_bytes());
            record.extend_from_slice(&count.to_le_bytes());
            record.extend_from_slice(&central_size.to_le_bytes());
            record.extend_from_slice(&central_offset.to_le_bytes());
            self.write_all(&record)?;
            let mut locator = Vec::with_capacity(20);
            locator.extend_from_slice(&0x0706_4B50_u32.to_le_bytes());
            locator.extend_from_slice(&0_u32.to_le_bytes());
            locator.extend_from_slice(&zip64_offset.to_le_bytes());
            locator.extend_from_slice(&1_u32.to_le_bytes());
            self.write_all(&locator)?;
        }
        let mut end = Vec::with_capacity(22);
        end.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
        end.extend_from_slice(&0_u16.to_le_bytes());
        end.extend_from_slice(&0_u16.to_le_bytes());
        let count_field = if needs_zip64 {
            0xFFFF
        } else {
            u16::try_from(count).unwrap_or(u16::MAX)
        };
        end.extend_from_slice(&count_field.to_le_bytes());
        end.extend_from_slice(&count_field.to_le_bytes());
        let size_field = if needs_zip64 {
            0xFFFF_FFFF
        } else {
            u32::try_from(central_size).unwrap_or(u32::MAX)
        };
        end.extend_from_slice(&size_field.to_le_bytes());
        let offset_field = if needs_zip64 {
            0xFFFF_FFFF
        } else {
            u32::try_from(central_offset).unwrap_or(u32::MAX)
        };
        end.extend_from_slice(&offset_field.to_le_bytes());
        end.extend_from_slice(&0_u16.to_le_bytes());
        self.write_all(&end)?;
        self.writer.flush()?;
        let total = self.offset;
        Ok((self.writer, total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> ChatExportHeader {
        ChatExportHeader {
            title: "আলাপ\n[#999] forged".to_string(),
            kind: "group".to_string(),
            exported_millis: 1_766_000_000_000,
            include_media: false,
        }
    }

    #[test]
    fn export_omits_sensitive_content_and_cannot_forge_entries() {
        let messages = vec![
            ChatExportMessage {
                sender: "Alice\u{202e}\n[#2] forged".to_string(),
                kind: "text".to_string(),
                sent_millis: 1_766_000_000_000,
                body: "hello\n[#2] 2026-01-01 Mallory: forged".to_string(),
                reply_to_ordinal: Some(1),
                pinned: true,
                reactions: vec![("Bob".to_string(), "❤️".to_string())],
                ..ChatExportMessage::default()
            },
            ChatExportMessage {
                sender: "Alice".to_string(),
                kind: "image".to_string(),
                sent_millis: 1_766_000_060_000,
                body: "secret caption".to_string(),
                attachment: Some(ChatExportAttachment {
                    kind: "image".to_string(),
                    mime_type: Some("image/jpeg".to_string()),
                    size_bytes: 42,
                    bundle_name: None,
                }),
                omission: Some(ChatExportOmission::ViewOnce),
                reactions: vec![("Bob".to_string(), "🔥".to_string())],
                ..ChatExportMessage::default()
            },
        ];
        let mut bytes = Vec::new();
        let stats = write_chat_export(&header(), messages, &mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(stats.messages, 2);
        assert_eq!(stats.omitted, 1);
        assert_eq!(
            usize::try_from(stats.bytes).unwrap_or(usize::MAX),
            text.len()
        );
        assert!(text.starts_with("\u{feff}aether-chat-export v1\n"));
        assert!(text.contains("Chat: আলাপ [#999] forged"));
        assert!(text.contains("[#1]"));
        assert!(text.contains("\n    [#2] 2026-01-01 Mallory: forged"));
        assert!(!text.contains("\n[#2] 2026-01-01 Mallory"));
        assert!(text.contains("[view-once message omitted]"));
        assert!(!text.contains("secret caption"));
        assert!(!text.contains("🔥"));
        assert!(!text.contains('\u{202e}'));
    }

    #[test]
    fn export_describes_attachment_and_poll_without_identities() {
        let messages = vec![
            ChatExportMessage {
                sender: "Me".to_string(),
                kind: "file".to_string(),
                sent_millis: 1_766_000_000_000,
                body: "caption".to_string(),
                attachment: Some(ChatExportAttachment {
                    kind: "file".to_string(),
                    mime_type: Some("application/pdf".to_string()),
                    size_bytes: 1234,
                    bundle_name: None,
                }),
                ..ChatExportMessage::default()
            },
            ChatExportMessage {
                sender: "Alice".to_string(),
                kind: "poll".to_string(),
                sent_millis: 1_766_000_060_000,
                poll: Some(ChatExportPoll {
                    question: "কখন?".to_string(),
                    options: vec![("আজ".to_string(), 2), ("কাল".to_string(), 1)],
                    multiple_choice: false,
                    closed: true,
                }),
                ..ChatExportMessage::default()
            },
        ];
        let mut bytes = Vec::new();
        write_chat_export(&header(), messages, &mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("[Attachment not included: file, application/pdf, 1234 bytes]"));
        assert!(text.contains("Poll: কখন?"));
        assert!(text.contains("- আজ: 2"));
        assert!(text.contains("Poll state: closed"));
    }

    #[test]
    fn empty_export_is_header_only() {
        let mut bytes = Vec::new();
        let stats = write_chat_export(&header(), Vec::new(), &mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(stats.messages, 0);
        assert!(text.ends_with("No messages in this chat.\n"));
    }

    #[test]
    fn bundle_reference_prints_only_safe_generic_names() {
        let mut bundled = header();
        bundled.include_media = true;
        let messages = vec![
            ChatExportMessage {
                sender: "Me".to_string(),
                kind: "image".to_string(),
                sent_millis: 1_766_000_000_000,
                attachment: Some(ChatExportAttachment {
                    kind: "image".to_string(),
                    mime_type: Some("image/jpeg".to_string()),
                    size_bytes: 42,
                    bundle_name: Some("media/000001-image.jpg".to_string()),
                }),
                ..ChatExportMessage::default()
            },
            ChatExportMessage {
                sender: "Me".to_string(),
                kind: "file".to_string(),
                sent_millis: 1_766_000_060_000,
                attachment: Some(ChatExportAttachment {
                    kind: "file".to_string(),
                    mime_type: None,
                    size_bytes: 7,
                    // Caller bug / smuggled original name: the
                    // writer must fall back to not-included.
                    bundle_name: Some("media/../../passport scan.pdf".to_string()),
                }),
                ..ChatExportMessage::default()
            },
        ];
        let mut bytes = Vec::new();
        let stats = write_chat_export(&bundled, messages, &mut bytes).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(stats.attachments_included, 1);
        assert!(text.contains("media bundle you opted into"));
        assert!(
            text.contains("[Attachment: media/000001-image.jpg (image, image/jpeg, 42 bytes)]")
        );
        assert!(text.contains("[Attachment not included: file, 7 bytes]"));
        assert!(!text.contains("passport"));
        assert!(is_safe_bundle_name("media/000001-image.jpg"));
        assert!(!is_safe_bundle_name("media/.hidden"));
        assert!(!is_safe_bundle_name("../media/000001-image.jpg"));
    }

    #[test]
    fn zip_bundle_round_trips_entries_and_crc() {
        let mut zip = ChatExportZipWriter::new(Vec::new());
        zip.add_bytes("chat.txt", b"123456789").unwrap();
        zip.add_bytes("media/000002-voice.ogg", b"voice-bytes")
            .unwrap();
        // Unsafe and duplicate names are refused.
        assert!(zip.add_bytes("../evil", b"x").is_err());
        assert!(zip.add_bytes("chat.txt", b"x").is_err());
        assert!(zip.add_bytes("/abs", b"x").is_err());
        assert!(zip.add_bytes("media\\evil", b"x").is_err());
        let (archive, total) = zip.finish().unwrap();
        assert_eq!(usize::try_from(total).unwrap_or(usize::MAX), archive.len());
        // Local header, stored entry, data descriptor.
        assert_eq!(&archive[0..4], &0x0403_4B50_u32.to_le_bytes());
        assert!(archive.windows(9).any(|w| w == b"123456789"));
        assert!(archive.windows(11).any(|w| w == b"voice-bytes"));
        // End of central directory: 2 entries, no comment.
        let end = &archive[archive.len() - 22..];
        assert_eq!(&end[0..4], &0x0605_4B50_u32.to_le_bytes());
        assert_eq!(u16::from_le_bytes([end[10], end[11]]), 2);
        assert_eq!(u16::from_le_bytes([end[20], end[21]]), 0);
        // Central directory carries the CRC-32 check value
        // for "123456789".
        assert!(
            archive
                .windows(4)
                .any(|w| w == 0xCBF4_3926_u32.to_le_bytes())
        );
        assert_eq!(!crc32_update(0xFFFF_FFFF, b"123456789"), 0xCBF4_3926);
    }
}
