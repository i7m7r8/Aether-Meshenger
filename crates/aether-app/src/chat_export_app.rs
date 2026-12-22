//! Explicit plain-text chat export from the chat sheet.
//!
//! This is a transcript, not a backup. The privacy rules
//! live in `aether_messaging::chat_export`; this module is
//! responsible for preparing only safe fields from local
//! records:
//!
//! - sender/reaction names are contact display names, "Me",
//!   or a generic unknown label — never an id prefix;
//! - media bodies are file names in the store, so they are
//!   never copied; attachments contribute kind/MIME/size
//!   only, never name/path/hash/bytes — unless the user
//!   explicitly opts into a media bundle ZIP, in which
//!   case included attachments ride under generic ordinal
//!   names after the same metadata strip as a send/share
//!   (a strip failure excludes that attachment, never
//!   falls back to the unstripped original);
//! - poll votes are aggregate counts, never voter names;
//! - deleted, view-once and disappearing rows are marked
//!   omitted before any body is prepared;
//! - unknown/future message kinds export no body, because
//!   their body may be structured data with identifiers.
//!
//! History is paged from the encrypted store on a worker
//! thread, so an unlimited conversation is not loaded into
//! RAM to export it. The scratch file has a generic name,
//! previous scratch exports are pruned, and the existing
//! one-hour external-handoff sweep also covers the folder.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aether_messaging::chat_export::{
    ChatExportAttachment, ChatExportHeader, ChatExportMessage, ChatExportOmission, ChatExportPoll,
    ChatExportZipWriter, write_chat_export,
};
use aether_store::records::{ConversationRecord, MessageRecord};
use rand::{TryRng, rngs::SysRng};
use slint::{ComponentHandle, SharedString};
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AppState, AppWindow, derive_store_key, is_bn, now_millis, tr, view_once_app};

/// One bundle-media candidate: (media id, transcript
/// ordinal, kind, local path, MIME type, file name).
type MediaCandidate = (
    String,
    usize,
    String,
    PathBuf,
    Option<String>,
    Option<String>,
);

/// Generic file name: no chat title, participant or date.
const CHAT_EXPORT_FILE_NAME: &str = "aether-chat.txt";
const CHAT_EXPORT_MIME: &str = "text/plain";
/// Opt-in media bundle: generic name, no title or date.
const CHAT_EXPORT_BUNDLE_FILE_NAME: &str = "aether-chat.zip";
const CHAT_EXPORT_BUNDLE_MIME: &str = "application/zip";
/// Transcript entry name inside the bundle.
const CHAT_EXPORT_BUNDLE_TRANSCRIPT: &str = "chat.txt";
/// Passphrase-encrypted export: generic name, no title/date.
const CHAT_EXPORT_ENCRYPTED_FILE_NAME: &str = "aether-chat.aetherenc";
const CHAT_EXPORT_ENCRYPTED_MIME: &str = "application/octet-stream";
/// Minimum export passphrase length, in characters — the
/// same floor as the encrypted backup passphrase.
const MIN_EXPORT_PASSPHRASE_CHARS: usize = 12;
/// Encrypted container magic. Layout:
/// `MAGIC || salt (16) || inner kind (1) || frame*`, where
/// each frame is `u32 BE length || nonce || ciphertext ||
/// tag` over at most [`ENC_CHUNK_BYTES`] of plaintext,
/// sealed with the Argon2id-derived key (same parameters
/// as the backup/store key) and AAD binding magic, salt,
/// inner kind, chunk sequence and a final-chunk flag — so
/// truncation, reordering, duplication and inner-kind
/// substitution are all detected, exactly like backup v4.
/// A terminating empty final chunk is required, then EOF.
const ENC_MAGIC: &[u8] = b"AETHER-CHAT-EXPORT-ENC-V1";
/// V2: same container, strong Argon2id profile (64 MiB,
/// t=3) instead of v1's OWASP-minimum profile. New exports
/// are v2; v1 files stay readable.
const ENC_MAGIC_V2: &[u8] = b"AETHER-CHAT-EXPORT-ENC-V2";
const ENC_CHUNK_BYTES: usize = 256 * 1024;
/// `nonce (12) || tag (16)` overhead of one sealed chunk.
const ENC_FRAME_OVERHEAD: usize = 28;

/// What an encrypted export wraps. Authenticated in the
/// header AAD, so a text export cannot be relabelled a ZIP
/// (or the reverse) without failing decryption.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EncryptedInnerKind {
    Text,
    Zip,
}

impl EncryptedInnerKind {
    fn code(self) -> u8 {
        match self {
            Self::Text => 1,
            Self::Zip => 2,
        }
    }
    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Text),
            2 => Some(Self::Zip),
            _ => None,
        }
    }
    fn file_name(self) -> &'static str {
        match self {
            Self::Text => CHAT_EXPORT_FILE_NAME,
            Self::Zip => CHAT_EXPORT_BUNDLE_FILE_NAME,
        }
    }
    fn mime(self) -> &'static str {
        match self {
            Self::Text => CHAT_EXPORT_MIME,
            Self::Zip => CHAT_EXPORT_BUNDLE_MIME,
        }
    }
}

fn enc_aad(
    magic: &[u8],
    salt: &[u8; 16],
    kind: EncryptedInnerKind,
    seq: u64,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(magic.len() + 16 + 1 + 8 + 1);
    aad.extend_from_slice(magic);
    aad.extend_from_slice(salt);
    aad.push(kind.code());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Validate an export passphrase pair. Returns a stable
/// error code the caller localises; the passphrase itself
/// is never logged or stored.
fn validate_export_passphrase(passphrase: &str, confirm: &str) -> Result<(), &'static str> {
    if passphrase.chars().count() < MIN_EXPORT_PASSPHRASE_CHARS {
        return Err("short");
    }
    if passphrase != confirm {
        return Err("mismatch");
    }
    Ok(())
}

/// Stream-encrypt `source` (a finished plain export) into
/// `destination`. Peak memory is one chunk, however large
/// the transcript/ZIP. The caller deletes the plaintext
/// source once this succeeds.
fn encrypt_export_file(
    source: &Path,
    destination: &Path,
    kind: EncryptedInnerKind,
    passphrase: &str,
) -> Result<(), String> {
    let mut reader =
        std::io::BufReader::new(std::fs::File::open(source).map_err(|error| error.to_string())?);
    let mut writer = std::io::BufWriter::new(
        std::fs::File::create(destination).map_err(|error| error.to_string())?,
    );
    let mut salt = [0_u8; 16];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|error| format!("OS random source unavailable: {error}"))?;
    let key = aether_crypto::derive_passphrase_key(passphrase, &salt)
        .map_err(|error| error.to_string())?;
    writer.write_all(ENC_MAGIC_V2).map_err(|e| e.to_string())?;
    writer.write_all(&salt).map_err(|e| e.to_string())?;
    writer
        .write_all(&[kind.code()])
        .map_err(|e| e.to_string())?;
    let mut seq = 0_u64;
    let mut buffer = Zeroizing::new(vec![0_u8; ENC_CHUNK_BYTES]);
    loop {
        // Fill the chunk fully (short reads are not EOF).
        let mut filled = 0_usize;
        while filled < ENC_CHUNK_BYTES {
            match reader.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) => return Err(error.to_string()),
            }
        }
        if filled == 0 {
            break;
        }
        let ciphertext = aether_crypto::aead::encrypt(
            &key,
            &buffer[..filled],
            &enc_aad(ENC_MAGIC_V2, &salt, kind, seq, false),
        )
        .map_err(|error| error.to_string())?;
        let len = u32::try_from(ciphertext.len()).expect("chunk frame fits u32");
        writer
            .write_all(&len.to_be_bytes())
            .map_err(|e| e.to_string())?;
        writer.write_all(&ciphertext).map_err(|e| e.to_string())?;
        seq += 1;
        if filled < ENC_CHUNK_BYTES {
            break;
        }
    }
    zeroize::Zeroize::zeroize(&mut *buffer);
    let ciphertext =
        aether_crypto::aead::encrypt(&key, &[], &enc_aad(ENC_MAGIC_V2, &salt, kind, seq, true))
            .map_err(|error| error.to_string())?;
    let len = u32::try_from(ciphertext.len()).expect("chunk frame fits u32");
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| e.to_string())?;
    writer.write_all(&ciphertext).map_err(|e| e.to_string())?;
    writer.flush().map_err(|error| error.to_string())
}

/// Stream-decrypt an encrypted export into `scratch_dir`
/// under its generic inner name. Wrong passphrase, tamper,
/// truncation and trailing bytes all fail the same way and
/// leave no partial plaintext behind.
fn decrypt_export_file(
    source: &Path,
    scratch_dir: &Path,
    passphrase: &str,
) -> Result<(PathBuf, EncryptedInnerKind), String> {
    const FAIL: &str = "decrypt-failed";
    let mut reader =
        std::io::BufReader::new(std::fs::File::open(source).map_err(|error| error.to_string())?);
    let mut magic = vec![0_u8; ENC_MAGIC.len()];
    reader
        .read_exact(&mut magic)
        .map_err(|_| FAIL.to_string())?;
    let magic: &'static [u8] = if magic == ENC_MAGIC_V2 {
        ENC_MAGIC_V2
    } else if magic == ENC_MAGIC {
        ENC_MAGIC
    } else {
        return Err(FAIL.to_string());
    };
    let mut salt = [0_u8; 16];
    reader.read_exact(&mut salt).map_err(|_| FAIL.to_string())?;
    let mut kind_byte = [0_u8; 1];
    reader
        .read_exact(&mut kind_byte)
        .map_err(|_| FAIL.to_string())?;
    let kind = EncryptedInnerKind::from_code(kind_byte[0]).ok_or_else(|| FAIL.to_string())?;
    let key = if magic == ENC_MAGIC_V2 {
        aether_crypto::derive_passphrase_key(passphrase, &salt)
            .map_err(|error| error.to_string())?
    } else {
        derive_store_key(passphrase, &salt).map_err(|error| error.to_string())?
    };
    let destination = scratch_dir.join(kind.file_name());
    let result = (|| -> Result<(), String> {
        let mut writer = std::io::BufWriter::new(
            std::fs::File::create(&destination).map_err(|error| error.to_string())?,
        );
        let mut seq = 0_u64;
        loop {
            let mut len_bytes = [0_u8; 4];
            reader
                .read_exact(&mut len_bytes)
                .map_err(|_| FAIL.to_string())?;
            let len = u32::from_be_bytes(len_bytes) as usize;
            if !(ENC_FRAME_OVERHEAD..=ENC_CHUNK_BYTES + ENC_FRAME_OVERHEAD).contains(&len) {
                return Err(FAIL.to_string());
            }
            let mut ciphertext = vec![0_u8; len];
            reader
                .read_exact(&mut ciphertext)
                .map_err(|_| FAIL.to_string())?;
            // The final flag is in the AAD; exactly one of
            // the two can verify.
            let (plain, is_final) = match aether_crypto::aead::decrypt(
                &key,
                &ciphertext,
                &enc_aad(magic, &salt, kind, seq, false),
            ) {
                Ok(plain) => (Zeroizing::new(plain), false),
                Err(_) => (
                    Zeroizing::new(
                        aether_crypto::aead::decrypt(
                            &key,
                            &ciphertext,
                            &enc_aad(magic, &salt, kind, seq, true),
                        )
                        .map_err(|_| FAIL.to_string())?,
                    ),
                    true,
                ),
            };
            seq += 1;
            if is_final {
                if !plain.is_empty() {
                    return Err(FAIL.to_string());
                }
                // Nothing may follow the final chunk.
                let mut extra = [0_u8; 1];
                if reader.read(&mut extra).map_err(|e| e.to_string())? != 0 {
                    return Err(FAIL.to_string());
                }
                break;
            }
            writer.write_all(&plain).map_err(|e| e.to_string())?;
        }
        writer.flush().map_err(|error| error.to_string())
    })();
    match result {
        Ok(()) => Ok((destination, kind)),
        Err(error) => {
            let _ = std::fs::remove_file(&destination);
            Err(error)
        }
    }
}
/// Store page size while streaming an export.
const EXPORT_PAGE: usize = 256;

/// Display name safe for an export. `display_name_for`
/// falls back to an id prefix for the UI; an exported file
/// must not carry that identifier fragment.
fn export_name(state: &AppState, peer_id: &str, cache: &mut HashMap<String, String>) -> String {
    if let Some(name) = cache.get(peer_id) {
        return name.clone();
    }
    let name = if peer_id == state.local_peer_id {
        "Me".to_string()
    } else {
        state
            .store
            .get_contact(peer_id)
            .ok()
            .flatten()
            .map(|contact| contact.display_name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "Unknown participant".to_string())
    };
    cache.insert(peer_id.to_string(), name.clone());
    name
}

fn omission_for(state: &AppState, record: &MessageRecord) -> Option<ChatExportOmission> {
    if record.kind == "deleted" {
        Some(ChatExportOmission::Deleted)
    } else if view_once_app::suppress_thumbnail(state, &record.id) {
        Some(ChatExportOmission::ViewOnce)
    } else if record.expires_at_millis.is_some() {
        // Even a not-yet-expired disappearing message is
        // withheld: exporting it would silently turn a
        // temporary message into a permanent transcript.
        Some(ChatExportOmission::Disappearing)
    } else {
        None
    }
}

fn prepare_message(
    state: &AppState,
    record: &MessageRecord,
    ordinals: &HashMap<String, usize>,
    reactions: &HashMap<String, Vec<(String, String)>>,
    pinned: &HashSet<String>,
    names: &mut HashMap<String, String>,
    bundle_names: &HashMap<String, (String, u64)>,
) -> ChatExportMessage {
    let omission = omission_for(state, record);
    let sender = export_name(state, &record.sender_id, names);
    let reply_to_ordinal = record
        .reply_to
        .as_deref()
        .and_then(|id| ordinals.get(id).copied());
    let forwarded = record.forwarded_from.as_deref().and_then(|encoded| {
        serde_json::from_str::<aether_messaging::types::ForwardInfo>(encoded).ok()
    });
    let mut prepared = ChatExportMessage {
        sender,
        kind: record.kind.clone(),
        sent_millis: record.sent_millis,
        reply_to_ordinal,
        pinned: pinned.contains(&record.id),
        edited_millis: record.edited_millis,
        forwarded_from: forwarded.as_ref().map(|info| info.from_name.clone()),
        forwarded_sent_millis: forwarded.as_ref().map(|info| info.original_sent_millis),
        reactions: reactions.get(&record.id).cloned().unwrap_or_default(),
        omission,
        ..ChatExportMessage::default()
    };
    if omission.is_some() {
        return prepared;
    }

    match record.kind.as_str() {
        "text" | "reply" | "system" => {
            prepared.body.clone_from(&record.body);
        }
        "poll" => {
            if let Ok(Some(poll)) = state.store.get_poll(&record.id) {
                let mut counts = vec![0_usize; poll.options.len()];
                for vote in &poll.votes {
                    for index in &vote.option_indexes {
                        if let Some(count) = counts.get_mut(*index) {
                            *count += 1;
                        }
                    }
                }
                prepared.poll = Some(ChatExportPoll {
                    question: poll.question.clone(),
                    options: poll.options.iter().cloned().zip(counts).collect(),
                    multiple_choice: poll.multiple_choice,
                    closed: poll.closed,
                });
            }
        }
        "image" | "video" | "voice" | "video_note" | "file" | "gif" | "sticker" => {
            // `record.body` is the file name for media rows;
            // it never enters the export.
            if let Some(media) = record
                .media_id
                .as_deref()
                .and_then(|id| state.store.get_media(id).ok().flatten())
            {
                let bundle = record
                    .media_id
                    .as_deref()
                    .and_then(|id| bundle_names.get(id));
                prepared.attachment = Some(ChatExportAttachment {
                    kind: media.kind,
                    mime_type: media.mime_type,
                    // Bundled size is the staged (possibly
                    // stripped) file's real size, so the
                    // transcript matches the ZIP entry.
                    size_bytes: bundle.map_or(media.size_bytes, |(_, size)| *size),
                    bundle_name: bundle.map(|(name, _)| name.clone()),
                });
            } else {
                prepared.attachment = Some(ChatExportAttachment {
                    kind: record.kind.clone(),
                    mime_type: None,
                    size_bytes: 0,
                    bundle_name: None,
                });
            }
        }
        _ => {
            // Future/structured kinds: no body. It may be
            // JSON carrying ids or coordinates, and a
            // transcript must not guess that it is prose.
        }
    }
    prepared
}

/// Lazy paged iterator over prepared export entries. A
/// store error is captured for the caller, which deletes
/// the partial plaintext file instead of presenting a
/// truncated transcript as complete.
struct ExportMessages {
    state: Arc<AppState>,
    conversation_id: String,
    offset: usize,
    buffer: VecDeque<MessageRecord>,
    ordinals: Arc<HashMap<String, usize>>,
    reactions: Arc<HashMap<String, Vec<(String, String)>>>,
    pinned: Arc<HashSet<String>>,
    bundle_names: Arc<HashMap<String, (String, u64)>>,
    names: HashMap<String, String>,
    error: Option<String>,
    done: bool,
}

impl Iterator for ExportMessages {
    type Item = ChatExportMessage;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(record) = self.buffer.pop_front() {
                return Some(prepare_message(
                    &self.state,
                    &record,
                    &self.ordinals,
                    &self.reactions,
                    &self.pinned,
                    &mut self.names,
                    &self.bundle_names,
                ));
            }
            if self.done {
                return None;
            }
            match self.state.store.list_messages_for_paged(
                &self.conversation_id,
                self.offset,
                EXPORT_PAGE,
            ) {
                Ok(page) => {
                    if page.is_empty() {
                        self.done = true;
                        return None;
                    }
                    self.offset += page.len();
                    self.buffer.extend(page);
                }
                Err(error) => {
                    self.error = Some(error.to_string());
                    self.done = true;
                    return None;
                }
            }
        }
    }
}

/// One attachment staged for the opt-in bundle.
struct PlannedMedia {
    bundle_name: String,
    /// File to stream into the ZIP: the original, or a
    /// metadata-stripped staging copy inside the scratch
    /// directory when stripping changed the bytes.
    source: PathBuf,
}

/// Conservative extension for a bundle entry: from the MIME
/// type when known, else a sanitised original extension,
/// else `bin`. The original name itself never travels.
fn bundle_extension(mime_type: Option<&str>, file_name: Option<&str>) -> String {
    let from_mime = match mime_type {
        Some("image/jpeg") => Some("jpg"),
        Some("image/png") => Some("png"),
        Some("image/gif") => Some("gif"),
        Some("image/webp") => Some("webp"),
        Some("image/heic") => Some("heic"),
        Some("image/avif") => Some("avif"),
        Some("video/mp4") => Some("mp4"),
        Some("video/webm") => Some("webm"),
        Some("video/quicktime") => Some("mov"),
        Some("audio/ogg") => Some("ogg"),
        Some("audio/mpeg") => Some("mp3"),
        Some("audio/mp4") => Some("m4a"),
        Some("audio/wav" | "audio/x-wav") => Some("wav"),
        Some("application/pdf") => Some("pdf"),
        Some("text/plain") => Some("txt"),
        _ => None,
    };
    if let Some(ext) = from_mime {
        return ext.to_string();
    }
    file_name
        .and_then(|name| Path::new(name).extension())
        .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
        .filter(|ext| {
            !ext.is_empty() && ext.len() <= 10 && ext.chars().all(|ch| ch.is_ascii_alphanumeric())
        })
        .unwrap_or_else(|| "bin".to_string())
}

/// Stage one bundle candidate: run the same metadata strip
/// as a send/share when that setting is on. `Ok(Some)` is
/// the file to bundle (original when unchanged/unknown, a
/// stripped staging copy when changed); `Ok(None)` excludes
/// the attachment — a strip failure never falls back to
/// bundling the unstripped original.
fn stage_bundle_media(
    state: &AppState,
    kind: &str,
    source: &Path,
    staging: &Path,
) -> Option<PathBuf> {
    if !crate::strip_media_metadata_enabled(state)
        || matches!(kind, "voice" | "video-note" | "video_note" | "sticker")
    {
        return Some(source.to_path_buf());
    }
    match crate::strip_media_file_streaming(source, staging) {
        Ok(Some(outcome)) if outcome.changed() => Some(staging.to_path_buf()),
        Ok(Some(_)) => {
            let _ = std::fs::remove_file(staging);
            Some(source.to_path_buf())
        }
        Ok(None)
            if crate::read_file_head(source)
                .is_some_and(|head| crate::is_document_magic(&head)) =>
        {
            // Document over a streaming cap: whole-buffer
            // stripper, exactly like a forward.
            let bytes = std::fs::read(source).ok()?;
            match crate::strip_outgoing_media(state, kind, &bytes) {
                Ok(std::borrow::Cow::Owned(stripped)) => {
                    std::fs::write(staging, &stripped).ok()?;
                    Some(staging.to_path_buf())
                }
                Ok(std::borrow::Cow::Borrowed(_)) => Some(source.to_path_buf()),
                Err(_) => None,
            }
        }
        Ok(None) => Some(source.to_path_buf()),
        Err(_) => {
            let _ = std::fs::remove_file(staging);
            None
        }
    }
}

fn prune_chat_exports(state: &AppState, keep: &Path) {
    let dir = state.data_dir.join("chat-exports");
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if entry.path() != keep {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Export outcome for an honest status line.
struct ExportOutcome {
    stats: aether_messaging::chat_export::ChatExportStats,
    /// Unique attachments bundled (opt-in ZIP only).
    media_included: usize,
    /// Unique attachments that could not be bundled
    /// (not downloaded, file gone, or metadata strip
    /// refused). They stay "not included" in the
    /// transcript.
    media_missing: usize,
}

fn is_media_kind(kind: &str) -> bool {
    matches!(
        kind,
        "image" | "video" | "voice" | "video_note" | "file" | "gif" | "sticker"
    )
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn write_export(
    state: &Arc<AppState>,
    conversation: &ConversationRecord,
    scratch_dir: &Path,
    include_media: bool,
) -> Result<ExportOutcome, String> {
    // First pass: ordinal map, plus (opt-in bundle only)
    // the media plan. Reply references use transcript
    // ordinals, so message ids never leave; bundle names
    // are generic ordinals, so file names never leave.
    let mut ordinals = HashMap::new();
    let mut offset = 0_usize;
    // media_id -> (ordinal, kind, local path, mime, name)
    let mut candidates: Vec<MediaCandidate> = Vec::new();
    let mut seen_media: HashSet<String> = HashSet::new();
    let mut media_missing = 0_usize;
    loop {
        let page = state
            .store
            .list_messages_for_paged(&conversation.id, offset, EXPORT_PAGE)
            .map_err(|error| error.to_string())?;
        if page.is_empty() {
            break;
        }
        for record in &page {
            let ordinal = ordinals.len() + 1;
            ordinals.insert(record.id.clone(), ordinal);
            if !include_media
                || !is_media_kind(&record.kind)
                || omission_for(state, record).is_some()
            {
                continue;
            }
            let Some(media_id) = record.media_id.as_deref() else {
                media_missing += 1;
                continue;
            };
            if !seen_media.insert(media_id.to_string()) {
                continue;
            }
            let media = state.store.get_media(media_id).ok().flatten();
            match media {
                Some(media) => match media.local_path.as_deref() {
                    Some(local) if Path::new(local).is_file() => {
                        candidates.push((
                            media_id.to_string(),
                            ordinal,
                            record.kind.clone(),
                            PathBuf::from(local),
                            media.mime_type.clone(),
                            media.file_name.clone(),
                        ));
                    }
                    _ => media_missing += 1,
                },
                None => media_missing += 1,
            }
        }
        offset += page.len();
    }
    if ordinals.is_empty() {
        return Err("empty".to_string());
    }

    // Stage bundle media before writing the transcript, so
    // the transcript only references attachments that will
    // really be in the ZIP. A metadata-strip refusal
    // excludes that attachment; it never bundles the
    // unstripped original.
    let mut planned: Vec<PlannedMedia> = Vec::new();
    let mut bundle_names: HashMap<String, (String, u64)> = HashMap::new();
    if include_media {
        let staging_dir = scratch_dir.join("staging");
        std::fs::create_dir_all(&staging_dir).map_err(|error| error.to_string())?;
        for (media_id, ordinal, kind, local, mime, file_name) in candidates {
            let safe_kind: String = kind
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                .collect();
            let bundle_name = format!(
                "media/{ordinal:06}-{safe_kind}.{}",
                bundle_extension(mime.as_deref(), file_name.as_deref())
            );
            let staging = staging_dir.join(format!("{ordinal:06}"));
            match stage_bundle_media(state, &kind, &local, &staging) {
                Some(source) => {
                    let size = std::fs::metadata(&source).map_or(0, |meta| meta.len());
                    bundle_names.insert(media_id, (bundle_name.clone(), size));
                    planned.push(PlannedMedia {
                        bundle_name,
                        source,
                    });
                }
                None => media_missing += 1,
            }
        }
    }
    let media_included = planned.len();

    // Reactions for this conversation only, with export-safe
    // names. Deleted/view-once/disappearing entries drop
    // their reactions in the core writer.
    let mut names = HashMap::new();
    let mut reactions: HashMap<String, Vec<(String, String)>> = HashMap::new();
    if let Ok(all) = state.store.list_reactions() {
        for reaction in all {
            if ordinals.contains_key(&reaction.message_id) {
                let name = export_name(state, &reaction.peer_id, &mut names);
                reactions
                    .entry(reaction.message_id)
                    .or_default()
                    .push((name, reaction.emoji));
            }
        }
    }

    let header = ChatExportHeader {
        title: conversation.title.clone(),
        kind: if conversation.is_saved_messages {
            "saved".to_string()
        } else {
            conversation.kind.clone()
        },
        exported_millis: now_millis(),
        include_media,
    };
    let mut messages = ExportMessages {
        state: state.clone(),
        conversation_id: conversation.id.clone(),
        offset: 0,
        buffer: VecDeque::new(),
        ordinals: Arc::new(ordinals),
        reactions: Arc::new(reactions),
        pinned: Arc::new(
            conversation
                .pinned_message_ids
                .iter()
                .cloned()
                .collect::<HashSet<_>>(),
        ),
        bundle_names: Arc::new(bundle_names),
        names,
        error: None,
        done: false,
    };
    // Bundle: transcript lands in a scratch file first, then
    // streams into the ZIP ahead of the media entries.
    let transcript_path = if include_media {
        scratch_dir.join(CHAT_EXPORT_BUNDLE_TRANSCRIPT)
    } else {
        scratch_dir.join(CHAT_EXPORT_FILE_NAME)
    };
    let file = std::fs::File::create(&transcript_path).map_err(|error| error.to_string())?;
    let mut writer = std::io::BufWriter::new(file);
    let export_stats = write_chat_export(&header, &mut messages, &mut writer)
        .map_err(|error| error.to_string())?;
    writer.flush().map_err(|error| error.to_string())?;
    drop(writer);
    if let Some(error) = messages.error {
        return Err(error);
    }
    if include_media {
        let bundle_path = scratch_dir.join(CHAT_EXPORT_BUNDLE_FILE_NAME);
        let bundle_file = std::fs::File::create(&bundle_path).map_err(|error| error.to_string())?;
        let mut zip = ChatExportZipWriter::new(std::io::BufWriter::new(bundle_file));
        let mut transcript =
            std::fs::File::open(&transcript_path).map_err(|error| error.to_string())?;
        zip.add_reader(CHAT_EXPORT_BUNDLE_TRANSCRIPT, &mut transcript)
            .map_err(|error| error.to_string())?;
        drop(transcript);
        for media in &planned {
            let mut source =
                std::fs::File::open(&media.source).map_err(|error| error.to_string())?;
            zip.add_reader(&media.bundle_name, &mut source)
                .map_err(|error| error.to_string())?;
        }
        zip.finish().map_err(|error| error.to_string())?;
        // Scratch plaintext/staging copies do not outlive
        // the bundle they were made for.
        let _ = std::fs::remove_file(&transcript_path);
        let _ = std::fs::remove_dir_all(scratch_dir.join("staging"));
    }
    Ok(ExportOutcome {
        stats: export_stats,
        media_included,
        media_missing,
    })
}

#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn export_chat(
    state: &Arc<AppState>,
    weak: &slint::Weak<AppWindow>,
    conversation_id: String,
    share: bool,
    include_media: bool,
    passphrase: Option<Zeroizing<String>>,
) {
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let scratch_dir: PathBuf = state
            .data_dir
            .join("chat-exports")
            .join(Uuid::now_v7().to_string());
        prune_chat_exports(&state, &scratch_dir);
        let encrypted = passphrase.is_some();
        let (file_name, mime) = if encrypted {
            (CHAT_EXPORT_ENCRYPTED_FILE_NAME, CHAT_EXPORT_ENCRYPTED_MIME)
        } else if include_media {
            (CHAT_EXPORT_BUNDLE_FILE_NAME, CHAT_EXPORT_BUNDLE_MIME)
        } else {
            (CHAT_EXPORT_FILE_NAME, CHAT_EXPORT_MIME)
        };
        let path = scratch_dir.join(file_name);
        let result = (|| -> Result<ExportOutcome, String> {
            let conversation = state
                .store
                .get_conversation(&conversation_id)
                .map_err(|error| error.to_string())?
                .ok_or_else(|| "unknown conversation".to_string())?;
            std::fs::create_dir_all(&scratch_dir).map_err(|error| error.to_string())?;
            let outcome = write_export(&state, &conversation, &scratch_dir, include_media)?;
            if let Some(passphrase) = &passphrase {
                // Encrypt the finished plain export, then
                // delete the plaintext: only the sealed
                // container reaches Save/Share.
                let (plain_name, kind) = if include_media {
                    (CHAT_EXPORT_BUNDLE_FILE_NAME, EncryptedInnerKind::Zip)
                } else {
                    (CHAT_EXPORT_FILE_NAME, EncryptedInnerKind::Text)
                };
                let plain_path = scratch_dir.join(plain_name);
                encrypt_export_file(&plain_path, &path, kind, passphrase)?;
                std::fs::remove_file(&plain_path).map_err(|error| error.to_string())?;
            }
            Ok(outcome)
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&scratch_dir);
        }
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let bn = is_bn(&state);
            // Honest encryption wording for every status.
            let encryption_note = if encrypted {
                if bn {
                    " পাসফ্রেজ দিয়ে এনক্রিপ্ট করা — পাসফ্রেজ হারালে ফাইল আর খোলা যাবে না।"
                } else {
                    " Encrypted with your passphrase — if you lose it, the file cannot be opened."
                }
            } else if bn {
                " ফাইলটি এনক্রিপ্ট করা নয়।"
            } else {
                " The file is not encrypted."
            };
            let media_suffix = |outcome: &ExportOutcome| -> String {
                if !include_media {
                    String::new()
                } else if bn {
                    format!(
                        " {}টি মিডিয়া ZIP-এ আছে, {}টি দেওয়া যায়নি।",
                        outcome.media_included, outcome.media_missing
                    )
                } else {
                    format!(
                        " {} media included in the ZIP, {} could not be included.",
                        outcome.media_included, outcome.media_missing
                    )
                }
            };
            let status = match result {
                Err(error) if error == "empty" => {
                    if bn {
                        "রপ্তানি করার মতো কোনো বার্তা নেই — ফাইল তৈরি হয়নি।".to_string()
                    } else {
                        "No messages to export — no file was created.".to_string()
                    }
                }
                Err(error) => {
                    warn!("chat export failed: {error}");
                    if bn {
                        "চ্যাট রপ্তানি করা যায়নি।".to_string()
                    } else {
                        "Chat could not be exported.".to_string()
                    }
                }
                Ok(outcome) if share => {
                    let export_stats = outcome.stats;
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::share_received_file(&state.data_dir, &path, mime) {
                            Ok(()) => {
                                if bn {
                                    format!(
                                        "{}টি বার্তা শেয়ারের জন্য তৈরি ({}টি বাদ)।{}{}",
                                        export_stats.messages,
                                        export_stats.omitted,
                                        encryption_note,
                                        media_suffix(&outcome)
                                    )
                                } else {
                                    format!(
                                        "{} messages ready to share ({} omitted).{}{}",
                                        export_stats.messages,
                                        export_stats.omitted,
                                        encryption_note,
                                        media_suffix(&outcome)
                                    )
                                }
                            }
                            Err(error) => {
                                warn!("chat export share failed: {error}");
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    "চ্যাট শেয়ার করা যায়নি।".to_string()
                                } else {
                                    "Sharing chat export failed.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = mime;
                        if bn {
                            format!(
                                "{}টি বার্তা সেভ হয়েছে: {} ({}টি বাদ)।{}{}",
                                export_stats.messages,
                                path.display(),
                                export_stats.omitted,
                                encryption_note,
                                media_suffix(&outcome)
                            )
                        } else {
                            format!(
                                "{} messages saved: {} ({} omitted).{}{}",
                                export_stats.messages,
                                path.display(),
                                export_stats.omitted,
                                encryption_note,
                                media_suffix(&outcome)
                            )
                        }
                    }
                }
                Ok(outcome) => {
                    let export_stats = outcome.stats;
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::export_received_file(&path, mime) {
                            Ok(location) => {
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    format!(
                                        "{}টি বার্তা সেভ হয়েছে: {location} ({}টি বাদ)।{}{}",
                                        export_stats.messages,
                                        export_stats.omitted,
                                        encryption_note,
                                        media_suffix(&outcome)
                                    )
                                } else {
                                    format!(
                                        "{} messages saved: {location} ({} omitted).{}{}",
                                        export_stats.messages,
                                        export_stats.omitted,
                                        encryption_note,
                                        media_suffix(&outcome)
                                    )
                                }
                            }
                            Err(error) => {
                                warn!("chat export save failed: {error}");
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    "চ্যাট সেভ করা যায়নি।".to_string()
                                } else {
                                    "Chat export could not be saved.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        let _ = mime;
                        if bn {
                            format!(
                                "{}টি বার্তা সেভ হয়েছে: {} ({}টি বাদ)।{}{}",
                                export_stats.messages,
                                path.display(),
                                export_stats.omitted,
                                encryption_note,
                                media_suffix(&outcome)
                            )
                        } else {
                            format!(
                                "{} messages saved: {} ({} omitted).{}{}",
                                export_stats.messages,
                                path.display(),
                                export_stats.omitted,
                                encryption_note,
                                media_suffix(&outcome)
                            )
                        }
                    }
                }
            };
            app.set_chat_export_status(SharedString::from(status));
        });
    });
}

/// Decrypt a passphrase-encrypted chat export the user
/// picks, then save the recovered transcript/ZIP (Android:
/// shared storage via the same export path; desktop: the
/// scratch path is reported). The passphrase is used once
/// and wiped; a wrong passphrase leaves no plaintext.
fn decrypt_chat_export(
    state: &Arc<AppState>,
    weak: &slint::Weak<AppWindow>,
    passphrase: Zeroizing<String>,
) {
    let state = state.clone();
    let weak = weak.clone();
    std::thread::spawn(move || {
        let scratch_dir: PathBuf = state
            .data_dir
            .join("chat-exports")
            .join(Uuid::now_v7().to_string());
        prune_chat_exports(&state, &scratch_dir);
        let result = (|| -> Result<Option<(PathBuf, EncryptedInnerKind)>, String> {
            let local = crate::pick_any_file().map_err(|error| {
                warn!("chat export decrypt picker failed: {error}");
                "picker".to_string()
            })?;
            let Some(local) = local else {
                return Ok(None); // cancelled
            };
            std::fs::create_dir_all(&scratch_dir).map_err(|error| error.to_string())?;
            decrypt_export_file(local.path(), &scratch_dir, &passphrase).map(Some)
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&scratch_dir);
        }
        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let bn = is_bn(&state);
            let status = match result {
                Ok(None) => {
                    if bn {
                        "কিছু খোলা হয়নি।".to_string()
                    } else {
                        "Nothing was opened.".to_string()
                    }
                }
                Err(error) if error == "decrypt-failed" => {
                    if bn {
                        "ফাইলটি খোলা যায়নি — পাসফ্রেজ ভুল, অথবা ফাইলটি নষ্ট/এনক্রিপ্ট করা রপ্তানি নয়।".to_string()
                    } else {
                        "Could not open the file — wrong passphrase, or it is corrupt / not an encrypted export.".to_string()
                    }
                }
                Err(error) => {
                    warn!("chat export decrypt failed: {error}");
                    if bn {
                        "ফাইলটি খোলা যায়নি।".to_string()
                    } else {
                        "Could not open the file.".to_string()
                    }
                }
                Ok(Some((path, kind))) => {
                    // Android hands the MIME to shared storage;
                    // desktop names it in the status, so the
                    // user knows whether a transcript or a
                    // media bundle came out of the container.
                    let mime = kind.mime();
                    #[cfg(target_os = "android")]
                    {
                        match crate::android::export_received_file(&path, mime) {
                            Ok(location) => {
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    format!("রপ্তানি খোলা হয়েছে, সেভ হয়েছে: {location}")
                                } else {
                                    format!("Export decrypted and saved: {location}")
                                }
                            }
                            Err(error) => {
                                warn!("chat export decrypt save failed: {error}");
                                let _ = std::fs::remove_dir_all(&scratch_dir);
                                if bn {
                                    "খোলা ফাইল সেভ করা যায়নি।".to_string()
                                } else {
                                    "Decrypted file could not be saved.".to_string()
                                }
                            }
                        }
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        if bn {
                            format!("রপ্তানি খোলা হয়েছে: {} ({mime})", path.display())
                        } else {
                            format!("Export decrypted: {} ({mime})", path.display())
                        }
                    }
                }
            };
            app.set_chat_export_status(SharedString::from(status));
        });
    });
}

/// Wire chat-sheet Export / Share / Decrypt callbacks.
/// Passphrase fields are cleared in the UI at submit,
/// before any Argon2id work, on every outcome.
pub fn wire(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_chat(
        move |conversation_id, share, include_media, encrypt, passphrase, confirm| {
            let mut passphrase = Zeroizing::new(passphrase.to_string());
            let mut confirm = Zeroizing::new(confirm.to_string());
            if let Some(app) = weak.upgrade() {
                app.set_chat_export_passphrase(SharedString::default());
                app.set_chat_export_confirm_passphrase(SharedString::default());
            }
            let passphrase = if encrypt {
                if let Err(code) = validate_export_passphrase(&passphrase, &confirm) {
                    if let Some(app) = weak.upgrade() {
                        let bn = is_bn(&state_clone);
                        app.set_chat_export_status(SharedString::from(if code == "short" {
                            if bn {
                                "রপ্তানির পাসফ্রেজ অন্তত ১২ অক্ষরের হতে হবে — কিছু রপ্তানি হয়নি।"
                            } else {
                                "Export passphrase must be at least 12 characters — nothing was exported."
                            }
                        } else if bn {
                            "পাসফ্রেজ দুটি মিলছে না — কিছু রপ্তানি হয়নি।"
                        } else {
                            "Export passphrases do not match — nothing was exported."
                        }));
                    }
                    return;
                }
                Some(std::mem::take(&mut passphrase))
            } else {
                None
            };
            zeroize::Zeroize::zeroize(&mut *confirm);
            if let Some(app) = weak.upgrade() {
                app.set_chat_export_status(SharedString::from(tr(
                    &state_clone,
                    "Preparing chat export…",
                    "চ্যাট রপ্তানি প্রস্তুত হচ্ছে…",
                )));
            }
            export_chat(
                &state_clone,
                &weak,
                conversation_id.to_string(),
                share,
                include_media,
                passphrase,
            );
        },
    );
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_decrypt_chat_export(move |passphrase| {
        let passphrase = Zeroizing::new(passphrase.to_string());
        if let Some(app) = weak.upgrade() {
            app.set_chat_export_passphrase(SharedString::default());
            app.set_chat_export_confirm_passphrase(SharedString::default());
        }
        if passphrase.is_empty() {
            if let Some(app) = weak.upgrade() {
                let bn = is_bn(&state_clone);
                app.set_chat_export_status(SharedString::from(if bn {
                    "আগে রপ্তানির পাসফ্রেজ দিন — তারপর এনক্রিপ্ট করা ফাইলটি বাছুন।"
                } else {
                    "Enter the export passphrase first — then pick the encrypted file."
                }));
            }
            return;
        }
        if let Some(app) = weak.upgrade() {
            app.set_chat_export_status(SharedString::from(tr(
                &state_clone,
                "Opening encrypted export…",
                "এনক্রিপ্ট করা রপ্তানি খোলা হচ্ছে…",
            )));
        }
        decrypt_chat_export(&state_clone, &weak, passphrase);
    });
}

#[cfg(test)]
mod encrypted_export_tests {
    use super::*;

    fn round_trip(kind: EncryptedInnerKind, plain: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("plain.bin");
        std::fs::write(&source, plain).unwrap();
        let sealed = dir.path().join(CHAT_EXPORT_ENCRYPTED_FILE_NAME);
        encrypt_export_file(&source, &sealed, kind, "correct horse battery").unwrap();
        (dir, sealed)
    }

    #[test]
    fn encrypted_export_round_trips_and_hides_plaintext() {
        let plain = "আলাপ গোপন বার্তা
"
        .repeat(100)
        .into_bytes();
        let (dir, sealed) = round_trip(EncryptedInnerKind::Text, &plain);
        let sealed_bytes = std::fs::read(&sealed).unwrap();
        assert!(sealed_bytes.starts_with(ENC_MAGIC_V2));
        assert!(
            !sealed_bytes
                .windows(plain.len().min(64))
                .any(|window| window == &plain[..plain.len().min(64)]),
            "plaintext must not appear in the sealed file"
        );
        let (opened, kind) =
            decrypt_export_file(&sealed, dir.path(), "correct horse battery").unwrap();
        assert_eq!(kind, EncryptedInnerKind::Text);
        assert_eq!(kind.mime(), CHAT_EXPORT_MIME);
        assert_eq!(EncryptedInnerKind::Zip.mime(), CHAT_EXPORT_BUNDLE_MIME);
        assert_eq!(opened.file_name().unwrap(), CHAT_EXPORT_FILE_NAME);
        assert_eq!(std::fs::read(opened).unwrap(), plain);
    }

    #[test]
    fn encrypted_export_wrong_passphrase_tamper_and_truncation_fail_clean() {
        let (dir, sealed) = round_trip(EncryptedInnerKind::Zip, b"PK fake zip bytes");
        // Wrong passphrase: no partial plaintext left behind.
        assert_eq!(
            decrypt_export_file(&sealed, dir.path(), "wrong passphrase!!").unwrap_err(),
            "decrypt-failed"
        );
        assert!(!dir.path().join(CHAT_EXPORT_BUNDLE_FILE_NAME).exists());
        // Tamper with the inner-kind byte: AAD-bound, fails.
        let mut bytes = std::fs::read(&sealed).unwrap();
        let kind_at = ENC_MAGIC_V2.len() + 16;
        bytes[kind_at] = EncryptedInnerKind::Text.code();
        let tampered = dir.path().join("tampered.aetherenc");
        std::fs::write(&tampered, &bytes).unwrap();
        assert!(decrypt_export_file(&tampered, dir.path(), "correct horse battery").is_err());
        // Truncation and trailing bytes both fail.
        let truncated = dir.path().join("truncated.aetherenc");
        std::fs::write(&truncated, &bytes[..bytes.len() - 8]).unwrap();
        assert!(decrypt_export_file(&truncated, dir.path(), "correct horse battery").is_err());
        let mut extended = std::fs::read(&sealed).unwrap();
        extended.push(0);
        let extended_path = dir.path().join("extended.aetherenc");
        std::fs::write(&extended_path, &extended).unwrap();
        assert!(decrypt_export_file(&extended_path, dir.path(), "correct horse battery").is_err());
        assert!(!dir.path().join(CHAT_EXPORT_BUNDLE_FILE_NAME).exists());
    }

    #[test]
    fn export_passphrase_validation_counts_characters() {
        assert_eq!(validate_export_passphrase("short", "short"), Err("short"));
        // 12 Bengali characters pass even though bytes differ.
        assert!(validate_export_passphrase("আলাপআলাপআলাপআ", "আলাপআলাপআলাপআ").is_ok());
        assert_eq!(
            validate_export_passphrase("correct horse", "correct horsf"),
            Err("mismatch")
        );
    }
}
