//! Streaming backup format v4: no RAM cap on backup size.
//!
//! The v1–v3 format held the whole payload in memory several
//! times over (media bytes, base64, JSON, ciphertext, and the
//! save-picker byte buffer), so a backup with gigabytes of
//! video could OOM the phone. V4 streams end to end:
//!
//! ```text
//! MAGIC (16) || salt (16) || frame*
//! frame = u32 BE ciphertext length || ChaCha20-Poly1305 chunk
//! ```
//!
//! Plaintext is chunked at [`CHUNK_BYTES`]; each chunk is sealed
//! with the Argon2id-derived key and AAD binding the magic, salt,
//! chunk sequence number and a final-chunk flag, so truncation,
//! reordering and duplication are all detected. A terminating
//! empty final chunk is required, followed by EOF.
//!
//! Inside the plaintext is a record stream
//! (`type u8 || u64 BE payload length || payload`):
//!
//! 1. `Meta` — JSON: version, creation time, identity hex,
//!    settings, extra settings (all bounded structs).
//! 2. `Media` × n — `u32 BE header length || header JSON ||
//!    raw bytes`. Raw media, no base64. Each file is
//!    BLAKE3-verified while it streams in and out.
//! 3. `Row` × n — `u16 BE table length || table || u32 BE key
//!    length || key || record JSON`, one store row at a time
//!    via [`Store::for_each_backup_row`] /
//!    [`Store::import_backup_rows`].
//! 4. `End` — JSON counts, verified against what was observed.
//!
//! Peak memory is one AEAD chunk plus the largest single store
//! record (a single message body), independent of total backup
//! size or media size. Media comes before rows so restore can
//! write files to disk first and then rewrite media-record
//! paths as rows stream into the store transaction; a failure
//! mid-restore rolls the store back (already-written media
//! files are hash-named orphans in `downloads/`, never pointed
//! at by a record).
//!
//! Legacy v1–v3 files still import through the old whole-file
//! path in `lib.rs`; they are inherently memory-bound by their
//! format. New exports are always v4.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use aether_crypto::Blake3Hasher;
use aether_crypto::aead::{decrypt, encrypt};
use aether_store::records::SettingsRecord;
use aether_store::{BackupRowWriter, Store};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::registration_lock::RegistrationLockRecord;
use crate::{
    APP_STATE_EXTRA_SETTINGS, BackupSummary, ExtraSettings, PersistedIdentity, derive_store_key,
    now_millis, registration_lock_app,
};

/// File magic identifying the streaming format. Legacy backups
/// start with a random salt, so a collision is negligible — and
/// a legacy file that did collide would fail AEAD verification
/// loudly rather than restore wrong data.
pub(crate) const MAGIC: &[u8; 16] = b"AETHER-BACKUP-V4";

/// Plaintext bytes per AEAD chunk. The frame-length bound on
/// read is derived from this, so a hostile file cannot force a
/// large allocation; it is a chunking constant, not a cap on
/// backup size.
const CHUNK_BYTES: usize = 256 * 1024;
/// Copy block for media files.
const COPY_BYTES: usize = 64 * 1024;
/// `nonce (12) || tag (16)` overhead of one sealed chunk.
const FRAME_OVERHEAD: usize = 28;

const RECORD_META: u8 = 1;
const RECORD_MEDIA: u8 = 2;
const RECORD_ROW: u8 = 3;
const RECORD_END: u8 = 4;

/// Bounded metadata heading the stream.
#[derive(Serialize, Deserialize)]
struct BackupMeta {
    version: u32,
    created_at_millis: u64,
    identity: String,
    settings: SettingsRecord,
    extra: ExtraSettings,
}

/// One embedded media file's header; raw bytes follow.
#[derive(Serialize, Deserialize)]
struct MediaHeader {
    blake3_hex: String,
    #[serde(default)]
    file_name: Option<String>,
    size_bytes: u64,
}

/// Trailing counts, verified against the observed stream.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct BackupEnd {
    records: u64,
    contacts: u64,
    conversations: u64,
    messages: u64,
    media_files: u64,
    media_bytes: u64,
}

fn chunk_aad(salt: &[u8; 16], seq: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 8 + 1);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Plaintext writer that seals 256 KiB chunks as they fill.
struct ChunkWriter<W: Write> {
    inner: W,
    key: zeroize::Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    seq: u64,
    buffer: Vec<u8>,
}

impl<W: Write> ChunkWriter<W> {
    fn new(mut inner: W, passphrase: &str) -> anyhow::Result<Self> {
        let mut salt = [0u8; 16];
        SysRng
            .try_fill_bytes(&mut salt)
            .expect("OS random source unavailable");
        let key = zeroize::Zeroizing::new(derive_store_key(passphrase, &salt)?);
        inner.write_all(MAGIC)?;
        inner.write_all(&salt)?;
        Ok(Self {
            inner,
            key,
            salt,
            seq: 0,
            buffer: Vec::with_capacity(CHUNK_BYTES),
        })
    }

    fn write_frame(&mut self, plaintext: &[u8], is_final: bool) -> anyhow::Result<()> {
        let ciphertext = encrypt(
            &self.key,
            plaintext,
            &chunk_aad(&self.salt, self.seq, is_final),
        )
        .map_err(|e| anyhow::anyhow!("backup encryption failed: {e}"))?;
        let len = u32::try_from(ciphertext.len()).expect("chunk frame fits u32");
        self.inner.write_all(&len.to_be_bytes())?;
        self.inner.write_all(&ciphertext)?;
        self.seq += 1;
        Ok(())
    }

    /// Flush any buffered plaintext, write the terminating
    /// final chunk, and return the underlying writer.
    fn finish(mut self) -> anyhow::Result<W> {
        if !self.buffer.is_empty() {
            let mut buffer = std::mem::take(&mut self.buffer);
            let result = self.write_frame(&buffer, false);
            zeroize::Zeroize::zeroize(&mut buffer);
            result?;
        }
        self.write_frame(&[], true)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChunkWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let room = CHUNK_BYTES - self.buffer.len();
            let take = room.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == CHUNK_BYTES {
                let mut buffer = std::mem::take(&mut self.buffer);
                let result = self
                    .write_frame(&buffer, false)
                    .map_err(std::io::Error::other);
                zeroize::Zeroize::zeroize(&mut buffer);
                result?;
                self.buffer = Vec::with_capacity(CHUNK_BYTES);
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Plaintext reader that opens one sealed chunk at a time and
/// refuses truncated, reordered or extended streams.
struct ChunkReader<R: Read> {
    inner: R,
    key: zeroize::Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    seq: u64,
    plain: Vec<u8>,
    pos: usize,
    saw_final: bool,
}

impl<R: Read> ChunkReader<R> {
    fn new(mut inner: R, passphrase: &str) -> anyhow::Result<Self> {
        let mut magic = [0u8; 16];
        inner
            .read_exact(&mut magic)
            .map_err(|_| anyhow::anyhow!("backup file is too short to be valid"))?;
        if &magic != MAGIC {
            anyhow::bail!("not a streaming (v4) backup");
        }
        let mut salt = [0u8; 16];
        inner
            .read_exact(&mut salt)
            .map_err(|_| anyhow::anyhow!("backup file is too short to be valid"))?;
        let key = zeroize::Zeroizing::new(derive_store_key(passphrase, &salt)?);
        Ok(Self {
            inner,
            key,
            salt,
            seq: 0,
            plain: Vec::new(),
            pos: 0,
            saw_final: false,
        })
    }

    fn fill(&mut self) -> std::io::Result<()> {
        if self.pos < self.plain.len() || self.saw_final {
            return Ok(());
        }
        let mut len_bytes = [0u8; 4];
        self.inner.read_exact(&mut len_bytes).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "backup decryption failed: wrong passphrase or corrupt file",
            )
        })?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if !(FRAME_OVERHEAD..=CHUNK_BYTES + FRAME_OVERHEAD).contains(&len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "backup decryption failed: wrong passphrase or corrupt file",
            ));
        }
        let mut ciphertext = vec![0u8; len];
        self.inner.read_exact(&mut ciphertext)?;
        // The final flag is part of the AAD; try non-final
        // first, then final. Exactly one can verify.
        let plain = decrypt(
            &self.key,
            &ciphertext,
            &chunk_aad(&self.salt, self.seq, false),
        )
        .or_else(|_| {
            decrypt(
                &self.key,
                &ciphertext,
                &chunk_aad(&self.salt, self.seq, true),
            )
            .inspect(|_| self.saw_final = true)
        })
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "backup decryption failed: wrong passphrase or corrupt file",
            )
        })?;
        self.seq += 1;
        if self.saw_final {
            if !plain.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "backup decryption failed: wrong passphrase or corrupt file",
                ));
            }
            // Nothing may follow the final chunk.
            let mut extra = [0u8; 1];
            if self.inner.read(&mut extra)? != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "backup decryption failed: wrong passphrase or corrupt file",
                ));
            }
        }
        zeroize::Zeroize::zeroize(&mut self.plain);
        self.plain = plain;
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for ChunkReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.fill()?;
        let available = &self.plain[self.pos..];
        let take = available.len().min(out.len());
        out[..take].copy_from_slice(&available[..take]);
        self.pos += take;
        Ok(take)
    }
}

fn write_record_header<W: Write>(
    writer: &mut W,
    record_type: u8,
    payload_len: u64,
) -> anyhow::Result<()> {
    writer.write_all(&[record_type])?;
    writer.write_all(&payload_len.to_be_bytes())?;
    Ok(())
}

fn write_record<W: Write>(writer: &mut W, record_type: u8, payload: &[u8]) -> anyhow::Result<()> {
    write_record_header(writer, record_type, payload.len() as u64)?;
    writer.write_all(payload)?;
    Ok(())
}

/// Export a v4 streaming backup to any writer (file, in tests a
/// `Vec`). Media files are hash-verified streaming before they
/// are embedded (missing/mismatched files are skipped and
/// logged, never faked), then copied through a 64 KiB buffer
/// with a second hash pass over the copied bytes so a file
/// changing mid-export fails the export instead of embedding
/// bytes that do not match their hash.
///
/// # Errors
///
/// Returns an error if the store cannot be read, a media file
/// changes during export, or the writer fails.
pub(crate) fn export_streaming<W: Write>(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    passphrase: &str,
    writer: W,
) -> anyhow::Result<BackupSummary> {
    let created_at_millis = now_millis();
    let meta = BackupMeta {
        version: crate::BACKUP_VERSION,
        created_at_millis,
        identity: identity.to_hex(),
        settings: store.settings()?,
        extra: extra.clone(),
    };
    let mut out = ChunkWriter::new(writer, passphrase)?;
    write_record(&mut out, RECORD_META, &serde_json::to_vec(&meta)?)?;

    // Media first (see module docs). Metadata list only; file
    // bytes stream.
    let mut seen = HashSet::new();
    let (mut media_files, mut media_bytes) = (0u64, 0u64);
    let (mut missing, mut mismatched) = (0usize, 0usize);
    for record in store.list_media().unwrap_or_default() {
        if !seen.insert(record.blake3_hex.clone()) {
            continue;
        }
        let Some(path) = record.local_path.as_deref() else {
            missing += 1;
            continue;
        };
        let Ok(file) = std::fs::File::open(path) else {
            missing += 1;
            continue;
        };
        let Ok(size_bytes) = file.metadata().map(|m| m.len()) else {
            missing += 1;
            continue;
        };
        match aether_crypto::blake3_hex_reader(file) {
            Ok(hash) if hash == record.blake3_hex => {}
            _ => {
                mismatched += 1;
                continue;
            }
        }
        let header = MediaHeader {
            blake3_hex: record.blake3_hex.clone(),
            file_name: record.file_name.clone(),
            size_bytes,
        };
        let header_json = serde_json::to_vec(&header)?;
        write_record_header(
            &mut out,
            RECORD_MEDIA,
            4 + header_json.len() as u64 + size_bytes,
        )?;
        out.write_all(
            &u32::try_from(header_json.len())
                .expect("media header fits u32")
                .to_be_bytes(),
        )?;
        out.write_all(&header_json)?;
        let mut file = std::fs::File::open(path)?;
        let mut hasher = Blake3Hasher::new();
        let mut remaining = size_bytes;
        let mut buffer = vec![0u8; COPY_BYTES];
        while remaining > 0 {
            let want = remaining.min(COPY_BYTES as u64) as usize;
            let read = file.read(&mut buffer[..want])?;
            if read == 0 {
                anyhow::bail!("media file changed during backup export: {path}");
            }
            hasher.update(&buffer[..read]);
            out.write_all(&buffer[..read])?;
            remaining -= read as u64;
        }
        if hasher.finalize_hex() != record.blake3_hex {
            anyhow::bail!("media file changed during backup export: {path}");
        }
        media_files += 1;
        media_bytes += size_bytes;
    }
    if missing > 0 || mismatched > 0 {
        info!(
            "backup media: {media_files} files embedded, {missing} not on device, {mismatched} hash mismatch skipped"
        );
    }

    let (mut contacts, mut conversations, mut messages) = (0u64, 0u64, 0u64);
    let records = store
        .for_each_backup_row(|table, key, json| -> anyhow::Result<()> {
            match table {
                "contacts" => contacts += 1,
                "conversations" => conversations += 1,
                "messages" => messages += 1,
                _ => {}
            }
            let mut payload = Vec::with_capacity(2 + table.len() + 4 + key.len() + json.len());
            payload.extend_from_slice(
                &u16::try_from(table.len())
                    .expect("table name fits u16")
                    .to_be_bytes(),
            );
            payload.extend_from_slice(table.as_bytes());
            payload.extend_from_slice(
                &u32::try_from(key.len())
                    .expect("record key fits u32")
                    .to_be_bytes(),
            );
            payload.extend_from_slice(key.as_bytes());
            payload.extend_from_slice(json);
            write_record(&mut out, RECORD_ROW, &payload)
        })
        .map_err(|e| anyhow::anyhow!("{e}"))? as u64;

    let end = BackupEnd {
        records,
        contacts,
        conversations,
        messages,
        media_files,
        media_bytes,
    };
    write_record(&mut out, RECORD_END, &serde_json::to_vec(&end)?)?;
    out.finish()?;
    info!(
        "backup exported (streaming v4): {contacts} contacts, {conversations} conversations, {messages} messages, {records} records, {media_files} media files ({media_bytes} bytes)"
    );
    Ok(BackupSummary {
        identity: PersistedIdentity::from_hex(&meta.identity)?,
        created_at_millis,
        contacts: contacts as usize,
        conversations: conversations as usize,
        messages: messages as usize,
        records: records as usize,
        media_files: media_files as usize,
        media_bytes,
    })
}

/// What one pass over a v4 stream observed.
struct ScanOutcome {
    summary: BackupSummary,
    extra: ExtraSettings,
    settings: SettingsRecord,
    saw_settings_row: bool,
    reg_lock: Option<RegistrationLockRecord>,
}

/// Read one record header; `Ok(None)` at clean plaintext EOF.
fn read_record_header<R: Read>(reader: &mut R) -> anyhow::Result<Option<(u8, u64)>> {
    let mut type_byte = [0u8; 1];
    if reader.read(&mut type_byte)? == 0 {
        return Ok(None);
    }
    let mut len_bytes = [0u8; 8];
    reader.read_exact(&mut len_bytes)?;
    Ok(Some((type_byte[0], u64::from_be_bytes(len_bytes))))
}

/// Read a whole record payload. Only used for bounded records
/// (meta, end, one store row); media payloads stream.
fn read_payload<R: Read>(reader: &mut R, len: u64) -> anyhow::Result<Vec<u8>> {
    let len = usize::try_from(len)
        .map_err(|_| anyhow::anyhow!("backup record too large for this device"))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

/// Safe restored-media path under `<data_dir>/downloads/`, same
/// rules as the legacy restore: final name component only,
/// content-hash prefix, never escapes the downloads directory.
fn restored_media_path(data_dir: &Path, header: &MediaHeader) -> Option<PathBuf> {
    let downloads = data_dir.join("downloads");
    let safe_name = header
        .file_name
        .as_deref()
        .and_then(|name| Path::new(name).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty() && !name.starts_with('.'))
        .unwrap_or_else(|| "media".to_string());
    let short_hash: String = header.blake3_hex.chars().take(16).collect();
    let path = downloads.join(format!("{short_hash}-{safe_name}"));
    (path.parent() == Some(downloads.as_path())).then_some(path)
}

/// Stream one media record's raw bytes to disk (or discard when
/// `data_dir` is `None`, the verify path), hash-verifying as
/// they pass. Returns the restored path when a file was kept.
fn consume_media<R: Read>(
    reader: &mut R,
    header: &MediaHeader,
    data_dir: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    let target = data_dir.and_then(|dir| restored_media_path(dir, header));
    // Write to a partial sibling and rename only after the hash
    // verifies, so a corrupt or interrupted restore never leaves
    // a plausible-looking media file behind.
    let partial = target.as_ref().and_then(|path| {
        if path.exists() {
            return None;
        }
        let parent = path.parent()?;
        std::fs::create_dir_all(parent).ok()?;
        Some(parent.join(format!(
            ".partial-{}-{}",
            header.blake3_hex.chars().take(16).collect::<String>(),
            uuid::Uuid::new_v4()
        )))
    });
    let mut file = match &partial {
        Some(partial) => Some(std::fs::File::create(partial)?),
        None => None,
    };
    let mut hasher = Blake3Hasher::new();
    let mut remaining = header.size_bytes;
    let mut buffer = vec![0u8; COPY_BYTES];
    let mut copy_result: anyhow::Result<()> = Ok(());
    while remaining > 0 {
        let want = remaining.min(COPY_BYTES as u64) as usize;
        match reader.read(&mut buffer[..want]) {
            Ok(0) => {
                copy_result = Err(anyhow::anyhow!(
                    "backup decryption failed: wrong passphrase or corrupt file"
                ));
                break;
            }
            Ok(read) => {
                hasher.update(&buffer[..read]);
                if let Some(file) = file.as_mut() {
                    if let Err(e) = file.write_all(&buffer[..read]) {
                        copy_result = Err(e.into());
                        break;
                    }
                }
                remaining -= read as u64;
            }
            Err(e) => {
                copy_result = Err(e.into());
                break;
            }
        }
    }
    if copy_result.is_ok() && hasher.finalize_hex() != header.blake3_hex {
        copy_result = Err(anyhow::anyhow!(
            "backup media {} failed hash check",
            header.blake3_hex
        ));
    }
    match (copy_result, partial, target) {
        (Ok(()), Some(partial), Some(target)) => {
            drop(file);
            std::fs::rename(&partial, &target)?;
            Ok(Some(target.to_string_lossy().into_owned()))
        }
        (Ok(()), _, target) => Ok(target.map(|p| p.to_string_lossy().into_owned())),
        (Err(e), partial, _) => {
            drop(file);
            if let Some(partial) = partial {
                let _ = std::fs::remove_file(partial);
            }
            Err(e)
        }
    }
}

/// One streaming pass over a v4 backup. With `row_writer` set,
/// rows are written into the store transaction as they arrive
/// (media-record paths rewritten to the files restored earlier
/// in the same pass); without it, the pass is a pure verify /
/// preview that still authenticates every chunk and hash-
/// verifies every media file.
fn scan<R: Read>(
    reader: R,
    passphrase: &str,
    data_dir: Option<&Path>,
    mut row_writer: Option<&mut BackupRowWriter<'_>>,
) -> anyhow::Result<ScanOutcome> {
    let mut reader = ChunkReader::new(reader, passphrase)?;
    let mut meta: Option<BackupMeta> = None;
    let mut restored: HashMap<String, String> = HashMap::new();
    let (mut records, mut contacts, mut conversations, mut messages) = (0u64, 0u64, 0u64, 0u64);
    let (mut media_files, mut media_bytes) = (0u64, 0u64);
    let mut saw_settings_row = false;
    let mut reg_lock = None;
    let mut phase = 0u8; // 0 = meta, 1 = media, 2 = rows, 3 = done
    loop {
        let Some((record_type, payload_len)) = read_record_header(&mut reader)? else {
            anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
        };
        match record_type {
            RECORD_META if phase == 0 => {
                let parsed: BackupMeta =
                    serde_json::from_slice(&read_payload(&mut reader, payload_len)?)?;
                if parsed.version == 0 || parsed.version > crate::BACKUP_VERSION {
                    anyhow::bail!("unsupported backup version {}", parsed.version);
                }
                meta = Some(parsed);
                phase = 1;
            }
            RECORD_MEDIA if phase == 1 => {
                if payload_len < 4 {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let mut header_len = [0u8; 4];
                reader.read_exact(&mut header_len)?;
                let header_len = u32::from_be_bytes(header_len) as u64;
                if 4 + header_len > payload_len {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let header: MediaHeader =
                    serde_json::from_slice(&read_payload(&mut reader, header_len)?)?;
                if payload_len != 4 + header_len + header.size_bytes {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                if let Some(path) = consume_media(&mut reader, &header, data_dir)? {
                    restored.insert(header.blake3_hex.clone(), path);
                }
                media_files += 1;
                media_bytes += header.size_bytes;
            }
            RECORD_ROW if phase == 1 || phase == 2 => {
                phase = 2;
                let payload = read_payload(&mut reader, payload_len)?;
                if payload.len() < 2 {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let table_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                if payload.len() < 2 + table_len + 4 {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let table = std::str::from_utf8(&payload[2..2 + table_len])
                    .map_err(|_| anyhow::anyhow!("backup row has a non-UTF8 table name"))?;
                let key_len = u32::from_be_bytes(
                    payload[2 + table_len..2 + table_len + 4]
                        .try_into()
                        .expect("4-byte key length"),
                ) as usize;
                if payload.len() < 2 + table_len + 4 + key_len {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let key_start = 2 + table_len + 4;
                let key = std::str::from_utf8(&payload[key_start..key_start + key_len])
                    .map_err(|_| anyhow::anyhow!("backup row has a non-UTF8 record key"))?;
                let json = &payload[key_start + key_len..];
                match table {
                    "contacts" => contacts += 1,
                    "conversations" => conversations += 1,
                    "messages" => messages += 1,
                    "settings" => saw_settings_row = true,
                    "app_state" if key == registration_lock_app::APP_STATE_REGISTRATION_LOCK => {
                        reg_lock = serde_json::from_slice::<RegistrationLockRecord>(json)
                            .ok()
                            .filter(RegistrationLockRecord::gates_registration);
                    }
                    _ => {}
                }
                records += 1;
                if let Some(writer) = row_writer.as_mut() {
                    if table == "media" {
                        // Repoint at the restored file, or clear
                        // the path honestly when the bytes were
                        // not in the backup and the old path does
                        // not exist on this device.
                        let mut value: serde_json::Value = serde_json::from_slice(json)?;
                        if let Some(object) = value.as_object_mut() {
                            let hash = object
                                .get("blake3_hex")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_string();
                            if let Some(path) = restored.get(&hash) {
                                object.insert(
                                    "local_path".to_string(),
                                    serde_json::Value::String(path.clone()),
                                );
                            } else if let Some(old) =
                                object.get("local_path").and_then(serde_json::Value::as_str)
                            {
                                if !Path::new(old).exists() {
                                    object
                                        .insert("local_path".to_string(), serde_json::Value::Null);
                                }
                            }
                        }
                        writer.write_row(table, key, &serde_json::to_vec(&value)?)?;
                    } else {
                        writer.write_row(table, key, json)?;
                    }
                }
            }
            RECORD_END if phase == 1 || phase == 2 => {
                let end: BackupEnd =
                    serde_json::from_slice(&read_payload(&mut reader, payload_len)?)?;
                let observed = BackupEnd {
                    records,
                    contacts,
                    conversations,
                    messages,
                    media_files,
                    media_bytes,
                };
                if end != observed {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                phase = 3;
                break;
            }
            _ => {
                anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
            }
        }
    }
    debug_assert_eq!(phase, 3);
    // No plaintext may follow the End record (the chunk layer
    // separately requires the final chunk and file EOF).
    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
    }
    let meta = meta.expect("meta precedes every other record");
    Ok(ScanOutcome {
        summary: BackupSummary {
            identity: PersistedIdentity::from_hex(&meta.identity)?,
            created_at_millis: meta.created_at_millis,
            contacts: contacts as usize,
            conversations: conversations as usize,
            messages: messages as usize,
            records: records as usize,
            media_files: media_files as usize,
            media_bytes,
        },
        extra: meta.extra,
        settings: meta.settings,
        saw_settings_row,
        reg_lock,
    })
}

/// Verify a v4 backup stream and report what restoring it
/// would bring back, plus the registration-lock record it
/// carries (if the lock is on), without changing anything.
///
/// # Errors
///
/// Returns an error if the stream is malformed, truncated, or
/// the passphrase is wrong.
pub(crate) fn inspect_streaming<R: Read>(
    reader: R,
    passphrase: &str,
) -> anyhow::Result<(BackupSummary, Option<RegistrationLockRecord>)> {
    let outcome = scan(reader, passphrase, None, None)?;
    Ok((outcome.summary, outcome.reg_lock))
}

/// Restore a v4 backup stream: media files stream to
/// `<data_dir>/downloads/` hash-verified, then rows stream into
/// one store transaction that replaces current data. A failure
/// anywhere rolls the store back untouched.
///
/// # Errors
///
/// Returns an error if the stream is malformed, truncated, or
/// the passphrase is wrong.
pub(crate) fn apply_streaming<R: Read>(
    store: &Store,
    reader: R,
    passphrase: &str,
    data_dir: Option<&Path>,
) -> anyhow::Result<BackupSummary> {
    let mut outcome: Option<ScanOutcome> = None;
    store
        .import_backup_rows(true, |writer| -> anyhow::Result<()> {
            outcome = Some(scan(reader, passphrase, data_dir, Some(writer))?);
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let outcome = outcome.expect("producer ran");
    if !outcome.saw_settings_row {
        store.put_settings(&outcome.settings)?;
    }
    // Extra settings ride in the meta record (and in the
    // app_state table); write them explicitly so a snapshot
    // taken before a settings key existed still restores
    // language, privacy and toggles — same rule as legacy.
    store.put_app_state(APP_STATE_EXTRA_SETTINGS, &outcome.extra)?;
    Ok(outcome.summary)
}

/// Whether the file at `path` is a v4 streaming backup (magic
/// prefix), as opposed to a legacy v1–v3 file.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub(crate) fn is_streaming_backup(path: &Path) -> anyhow::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 16];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(&magic == MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Warn-log helper kept for parity with the legacy restore's
/// skipped-media logging; v4 media failures are hard errors, so
/// this only fires for a downloads directory that cannot be
/// created (media then restores as not-downloaded).
pub(crate) fn warn_media_dir(data_dir: &Path) {
    let downloads = data_dir.join("downloads");
    if std::fs::create_dir_all(&downloads).is_err() {
        warn!(
            "backup media: could not create {}, media will restore as not-downloaded",
            downloads.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_store(dir: &Path) -> Store {
        Store::open(dir.join("store.redb"), [7u8; 32]).unwrap()
    }

    fn identity() -> PersistedIdentity {
        PersistedIdentity::from_identity(&crate::Identity::generate())
    }

    #[test]
    fn streaming_round_trip_with_media_larger_than_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        // Media bigger than one AEAD chunk, deterministic bytes.
        let media_bytes: Vec<u8> = (0..(CHUNK_BYTES * 2 + 12345))
            .map(|i| (i % 251) as u8)
            .collect();
        let media_path = dir.path().join("video.mp4");
        std::fs::write(&media_path, &media_bytes).unwrap();
        let hash = aether_crypto::blake3_hex(&media_bytes);
        store
            .put_media(&aether_store::MediaRecord {
                id: "media-1".to_string(),
                kind: "video".to_string(),
                file_name: Some("video.mp4".to_string()),
                mime_type: Some("video/mp4".to_string()),
                size_bytes: media_bytes.len() as u64,
                blake3_hex: hash,
                local_path: Some(media_path.to_string_lossy().into_owned()),
            })
            .unwrap();
        store
            .put_app_state("known_peers", &"peer-blob".to_string())
            .unwrap();

        let mut bytes = Vec::new();
        let summary = export_streaming(
            &store,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes,
        )
        .unwrap();
        assert_eq!(summary.media_files, 1);
        assert_eq!(summary.media_bytes, media_bytes.len() as u64);
        assert!(bytes.starts_with(MAGIC));
        // No base64 inflation: file is close to raw media size.
        assert!(bytes.len() < media_bytes.len() + 64 * 1024);

        let (inspected, reg_lock) =
            inspect_streaming(Cursor::new(&bytes), "correct horse battery").unwrap();
        assert_eq!(inspected.records, summary.records);
        assert!(reg_lock.is_none());
        assert!(inspect_streaming(Cursor::new(&bytes), "wrong passphrase").is_err());

        // Restore into a fresh store + data dir.
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = test_store(dir2.path());
        let restored = apply_streaming(
            &store2,
            Cursor::new(&bytes),
            "correct horse battery",
            Some(dir2.path()),
        )
        .unwrap();
        assert_eq!(restored.records, summary.records);
        let record = store2.get_media("media-1").unwrap().unwrap();
        let restored_path = record.local_path.expect("media path restored");
        assert!(restored_path.starts_with(dir2.path().to_string_lossy().as_ref()));
        assert_eq!(std::fs::read(&restored_path).unwrap(), media_bytes);
        assert_eq!(
            store2
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );
    }

    #[test]
    fn truncated_and_tampered_streams_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        store
            .put_app_state("known_peers", &"peer-blob".to_string())
            .unwrap();
        let mut bytes = Vec::new();
        export_streaming(
            &store,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes,
        )
        .unwrap();
        // Truncation at several points.
        for cut in [20, bytes.len() / 2, bytes.len() - 1] {
            assert!(
                inspect_streaming(Cursor::new(&bytes[..cut]), "correct horse battery").is_err(),
                "truncated at {cut} must fail"
            );
        }
        // Trailing garbage after the final chunk.
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(inspect_streaming(Cursor::new(&extended), "correct horse battery").is_err());
        // Bit flip in the ciphertext.
        let mut tampered = bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        assert!(inspect_streaming(Cursor::new(&tampered), "correct horse battery").is_err());
    }

    #[test]
    fn failed_restore_leaves_store_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        store
            .put_app_state("known_peers", &"original".to_string())
            .unwrap();
        let mut bytes = Vec::new();
        export_streaming(
            &store,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes,
        )
        .unwrap();
        // Corrupt the tail: rows may stream, but the store
        // transaction must roll back.
        let mut tampered = bytes.clone();
        let last = tampered.len() - 5;
        tampered[last] ^= 1;
        assert!(
            apply_streaming(
                &store,
                Cursor::new(&tampered),
                "correct horse battery",
                Some(dir.path())
            )
            .is_err()
        );
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("original")
        );
    }
}
