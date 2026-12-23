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
use aether_crypto::aead::{decrypt, derive_passphrase_key, encrypt};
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
/// V5: identical stream, but the passphrase key uses the
/// strong Argon2id profile (64 `MiB`, t=3) instead of the
/// OWASP-minimum profile v4 inherited from `derive_store_key`.
/// New exports are always v5; v4 files stay readable.
pub(crate) const MAGIC_V5: &[u8; 16] = b"AETHER-BACKUP-V5";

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

fn chunk_aad(magic: &[u8; 16], salt: &[u8; 16], seq: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 8 + 1);
    aad.extend_from_slice(magic);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Plaintext writer that seals 256 `KiB` chunks as they fill.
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
        let key = derive_passphrase_key(passphrase, &salt).map_err(|e| anyhow::anyhow!("{e}"))?;
        inner.write_all(MAGIC_V5)?;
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
            &chunk_aad(MAGIC_V5, &self.salt, self.seq, is_final),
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
    magic: &'static [u8; 16],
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
        let magic: &'static [u8; 16] = if &magic == MAGIC_V5 {
            MAGIC_V5
        } else if &magic == MAGIC {
            MAGIC
        } else {
            anyhow::bail!("not a streaming (v4/v5) backup");
        };
        let mut salt = [0u8; 16];
        inner
            .read_exact(&mut salt)
            .map_err(|_| anyhow::anyhow!("backup file is too short to be valid"))?;
        let key = if magic == MAGIC_V5 {
            derive_passphrase_key(passphrase, &salt).map_err(|e| anyhow::anyhow!("{e}"))?
        } else {
            derive_store_key(passphrase, &salt)?
        };
        Ok(Self {
            magic,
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
            &chunk_aad(self.magic, &self.salt, self.seq, false),
        )
        .or_else(|_| {
            decrypt(
                &self.key,
                &ciphertext,
                &chunk_aad(self.magic, &self.salt, self.seq, true),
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

impl<R: Read> Drop for ChunkReader<R> {
    fn drop(&mut self) {
        // The last decrypted chunk (identity hex, record JSON)
        // must not linger in freed memory after the pass.
        zeroize::Zeroize::zeroize(&mut self.plain);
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
/// logged, never faked), then copied through a 64 `KiB` buffer
/// with a second hash pass over the copied bytes so a file
/// changing mid-export fails the export instead of embedding
/// bytes that do not match their hash.
///
/// # Errors
///
/// Returns an error if the store cannot be read, a media file
/// changes during export, or the writer fails.
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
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
    // Scrub never-export fields (TURN URL/username/credential
    // in the settings copy) from meta too; store rows are
    // filtered inside `for_each_backup_row` itself.
    let mut meta_json = serde_json::to_value(&meta)?;
    aether_store::scrub_archive_row(&mut meta_json);
    write_record(&mut out, RECORD_META, &serde_json::to_vec(&meta_json)?)?;

    // Media first (see module docs). Metadata list only; file
    // bytes stream.
    let mut seen = HashSet::new();
    let (mut media_files, mut media_bytes) = (0u64, 0u64);
    let (mut missing, mut mismatched) = (0usize, 0usize);
    for record in store.list_media()? {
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
            let want = usize::try_from(remaining.min(COPY_BYTES as u64)).unwrap_or(COPY_BYTES);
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
    let mut written_records = 0u64;
    store
        .for_each_backup_row(|table, key, json| -> anyhow::Result<()> {
            // Never-export rows/fields were already filtered
            // by the store (`archive_filter`); every row seen
            // here is written and counted.
            match table {
                "contacts" => contacts += 1,
                "conversations" => conversations += 1,
                "messages" => messages += 1,
                _ => {}
            }
            written_records += 1;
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
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let records = written_records;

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
        contacts: usize::try_from(contacts).unwrap_or(usize::MAX),
        conversations: usize::try_from(conversations).unwrap_or(usize::MAX),
        messages: usize::try_from(messages).unwrap_or(usize::MAX),
        records: usize::try_from(records).unwrap_or(usize::MAX),
        media_files: usize::try_from(media_files).unwrap_or(usize::MAX),
        media_bytes,
    })
}

/// What the restore preview promised, bound into the apply
/// pass. The picker hands back a path (desktop/iOS: the real
/// file; Android: a cache-dir temp copy), and the file at that
/// path can change between preview and confirm — swapped,
/// overwritten by a sync tool, or truncated. Without this
/// binding, confirm would restore whatever is there now while
/// the registration-lock gate and the counts the user approved
/// came from the previewed file. The apply pass therefore
/// re-checks identity (by hash — the identity hex itself is
/// secret material and is not retained), creation time, every
/// count and the registration-lock record inside the store
/// transaction: a mismatch fails the producer, so the store
/// rolls back untouched. Media files written before a late
/// (count) mismatch are hash-named orphans, as with any failed
/// restore; an identity/creation mismatch fails on the meta
/// record, before any media is written.
pub(crate) struct ExpectedBackup {
    identity_hash: String,
    created_at_millis: u64,
    records: u64,
    contacts: u64,
    conversations: u64,
    messages: u64,
    media_files: u64,
    media_bytes: u64,
    reg_lock: Option<RegistrationLockRecord>,
    space: RestoreSpaceEstimate,
}

impl ExpectedBackup {
    /// Bind a preview summary (and the registration-lock
    /// record the preview found) for the confirm pass.
    pub(crate) fn from_preview(
        summary: &BackupSummary,
        reg_lock: Option<&RegistrationLockRecord>,
        space: RestoreSpaceEstimate,
    ) -> Self {
        Self {
            identity_hash: aether_crypto::blake3_hex(summary.identity.to_hex().as_bytes()),
            created_at_millis: summary.created_at_millis,
            records: summary.records as u64,
            contacts: summary.contacts as u64,
            conversations: summary.conversations as u64,
            messages: summary.messages as u64,
            media_files: summary.media_files as u64,
            media_bytes: summary.media_bytes,
            reg_lock: reg_lock.cloned(),
            space,
        }
    }

    fn check_meta(&self, meta: &BackupMeta) -> anyhow::Result<()> {
        if aether_crypto::blake3_hex(meta.identity.as_bytes()) != self.identity_hash
            || meta.created_at_millis != self.created_at_millis
        {
            anyhow::bail!("backup file changed since it was previewed — pick it again");
        }
        Ok(())
    }

    /// `observed` is the post-filter summary counts (what
    /// restore will actually write), not the file's raw End
    /// counts: an old archive's never-export rows are dropped
    /// on import, so preview and confirm must agree on the
    /// filtered totals.
    fn check_end(
        &self,
        observed: &BackupEnd,
        reg_lock: Option<&RegistrationLockRecord>,
    ) -> anyhow::Result<()> {
        if observed.records != self.records
            || observed.contacts != self.contacts
            || observed.conversations != self.conversations
            || observed.messages != self.messages
            || observed.media_files != self.media_files
            || observed.media_bytes != self.media_bytes
            || reg_lock != self.reg_lock.as_ref()
        {
            anyhow::bail!("backup file changed since it was previewed — pick it again");
        }
        Ok(())
    }
}

impl ExpectedBackup {
    /// Space estimate bound at preview time (media that will
    /// actually be written, given what already sits in
    /// `downloads/`, plus store growth and margin).
    #[must_use]
    pub(crate) fn space_estimate(&self) -> RestoreSpaceEstimate {
        self.space
    }
}

/// Estimated additional free space a restore needs on the
/// data directory's filesystem. An estimate, not a guarantee:
/// the store transaction's exact growth depends on redb page
/// reuse and index sizes, so the figure carries margin and a
/// mid-restore disk-full still rolls the store back. Its job
/// is to refuse the obvious case — gigabytes of media onto a
/// nearly full phone — before anything is written, instead of
/// failing halfway and leaving hash-named media orphans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestoreSpaceEstimate {
    /// Media bytes that will actually be written (files
    /// already in `downloads/` under their restored name are
    /// not rewritten and do not count), plus per-file
    /// allocation slack.
    pub(crate) media_bytes_to_write: u64,
    /// Estimated store-file growth for the replace
    /// transaction: encrypted rows plus derived indexes
    /// (word/trigram/typo/conversation), which multiply text.
    pub(crate) store_bytes: u64,
    /// Total additional free space to require, margin included.
    pub(crate) required_bytes: u64,
}

/// Build a [`RestoreSpaceEstimate`] from observed parts.
/// `media_bytes_to_write` already includes per-file slack;
/// `row_bytes` is the plaintext row payload total.
#[must_use]
pub(crate) fn estimate_restore_space(
    media_bytes_to_write: u64,
    row_bytes: u64,
    records: u64,
    messages: u64,
) -> RestoreSpaceEstimate {
    // Encrypted row values are close to plaintext size; the
    // derived indexes are the multiplier (a trigram entry per
    // distinct 3-char window, word postings, conversation
    // postings, typo deletion variants per distinct token),
    // hence row bytes counted fourfold plus a
    // per-message allowance and a fixed base for table roots
    // and the identity/settings writes after the transaction.
    let store_bytes = row_bytes
        .saturating_mul(4)
        .saturating_add(messages.saturating_mul(2048))
        .saturating_add(records.saturating_mul(256))
        .saturating_add(1024 * 1024);
    let subtotal = media_bytes_to_write.saturating_add(store_bytes);
    // Margin for filesystem allocation granularity, redb
    // copy-on-write page churn and other apps writing
    // concurrently: 5% of the subtotal, at least 2 MiB.
    let margin = (subtotal / 20).max(2 * 1024 * 1024);
    RestoreSpaceEstimate {
        media_bytes_to_write,
        store_bytes,
        required_bytes: subtotal.saturating_add(margin),
    }
}

/// Human size for space messages (`1.5 GB`, `320 MB`).
#[must_use]
#[expect(clippy::cast_precision_loss)] // display only, 1 decimal
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub(crate) fn insufficient_space_message(estimate: RestoreSpaceEstimate, available: u64) -> String {
    format!(
        "not enough free space to restore this backup (needs about {}: {} media + {} store growth, free {}) — free up space and try again",
        format_bytes(estimate.required_bytes),
        format_bytes(estimate.media_bytes_to_write),
        format_bytes(estimate.store_bytes),
        format_bytes(available)
    )
}

/// Free bytes available to this process on the filesystem
/// holding `path` (nearest existing ancestor), or `None` when
/// the platform query is unavailable or fails — callers then
/// proceed without the pre-check rather than blocking a
/// restore on a broken probe; the store transaction still
/// rolls back on a real disk-full. Note this is filesystem
/// free space: an Android per-app quota below that is not
/// visible to `statvfs`, so the check can pass and the write
/// still fail, never the reverse.
#[must_use]
pub(crate) fn available_space_bytes(path: &Path) -> Option<u64> {
    let existing = path.ancestors().find(|ancestor| ancestor.exists())?;
    available_space_bytes_existing(existing)
}

#[cfg(unix)]
#[allow(unsafe_code)] // statvfs(2) on a NUL-terminated path copy
fn available_space_bytes_existing(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is a live NUL-terminated string for the
    // call; `stat` is fully overwritten by statvfs on success
    // and only read when it returns 0.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) } != 0 {
        return None;
    }
    // f_bavail: blocks available to unprivileged users (the
    // reserved-block-adjusted figure). Field widths vary by
    // libc (Android/Linux/macOS), hence the u128 funnel.
    let blocks = u128::from(stat.f_bavail);
    let block_size = u128::from(stat.f_frsize);
    if block_size == 0 {
        return None;
    }
    u64::try_from(blocks.saturating_mul(block_size))
        .ok()
        .or(Some(u64::MAX))
}

#[cfg(windows)]
#[allow(unsafe_code)] // GetDiskFreeSpaceExW on a NUL-terminated wide path
fn available_space_bytes_existing(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available_to_caller: *mut u64,
            total_number_of_bytes: *mut u64,
            total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available: u64 = 0;
    // SAFETY: `wide` is a live NUL-terminated UTF-16 string
    // for the call; the out-pointers are valid and the two
    // totals we do not need are null, as the API allows.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(available)
}

#[cfg(not(any(unix, windows)))]
fn available_space_bytes_existing(_path: &Path) -> Option<u64> {
    None
}

/// `Some((required, available))` when the filesystem holding
/// `data_dir` provably has less free space than the estimate
/// requires; `None` when there is enough, or when free space
/// cannot be determined on this platform.
#[must_use]
pub(crate) fn restore_space_shortfall(
    data_dir: &Path,
    estimate: RestoreSpaceEstimate,
) -> Option<(u64, u64)> {
    let available = available_space_bytes(data_dir)?;
    (available < estimate.required_bytes).then_some((estimate.required_bytes, available))
}

/// Refuse a restore up front when free space provably cannot
/// hold it, before any media file or store page is written.
///
/// # Errors
///
/// Returns a localisable error naming the estimated need and
/// the free space when the pre-check fails.
pub(crate) fn ensure_restore_space(
    data_dir: &Path,
    estimate: RestoreSpaceEstimate,
) -> anyhow::Result<()> {
    if let Some((_required, available)) = restore_space_shortfall(data_dir, estimate) {
        anyhow::bail!(insufficient_space_message(estimate, available));
    }
    Ok(())
}

/// What one pass over a v4 stream observed.
struct ScanOutcome {
    summary: BackupSummary,
    extra: ExtraSettings,
    settings: SettingsRecord,
    saw_settings_row: bool,
    reg_lock: Option<RegistrationLockRecord>,
    space: RestoreSpaceEstimate,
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
/// (meta, end, one store row); media payloads stream. The
/// buffer grows only as bytes actually arrive: `len` is a
/// claimed length inside an authenticated stream, and a
/// crafted backup (valid passphrase, hostile author) must not
/// be able to force a multi-gigabyte allocation by claiming
/// one. A genuinely huge record (one enormous message body)
/// still reads in full — unlimited, but paid for byte by byte.
/// The payload is plaintext (meta carries the identity), so it
/// is wiped on drop and on the error path.
fn read_payload<R: Read>(reader: &mut R, len: u64) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(
        usize::try_from(len.min(COPY_BYTES as u64)).unwrap_or(0),
    ));
    let mut buffer = vec![0u8; COPY_BYTES];
    let mut remaining = len;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(COPY_BYTES as u64)).unwrap_or(COPY_BYTES);
        match reader.read(&mut buffer[..want]) {
            Ok(0) => {
                anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file")
            }
            Ok(read) => {
                payload.extend_from_slice(&buffer[..read]);
                remaining -= read as u64;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(payload)
}

/// Safe restored-media path under `<data_dir>/downloads/`, same
/// rules as the legacy restore: final name component only,
/// content-hash prefix, never escapes the downloads directory.
fn restored_media_path(data_dir: &Path, header: &MediaHeader) -> Option<PathBuf> {
    media_target_path(data_dir, &header.blake3_hex, header.file_name.as_deref())
}

/// Restored-media target for one embedded file, shared with
/// the legacy restore's space estimate so both formats agree
/// on which files already exist and will not be rewritten.
#[must_use]
pub(crate) fn media_target_path(
    data_dir: &Path,
    blake3_hex: &str,
    file_name: Option<&str>,
) -> Option<PathBuf> {
    let downloads = data_dir.join("downloads");
    let safe_name = file_name
        .and_then(|name| Path::new(name).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty() && !name.starts_with('.'))
        .unwrap_or_else(|| "media".to_string());
    let short_hash: String = blake3_hex.chars().take(16).collect();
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
    // An existing target is only reused when its bytes hash
    // to the header: the name carries just a 16-hex-char hash
    // prefix, so a planted/corrupt/colliding file at that path
    // must never be pointed at by the restored record.
    let existing_verified = target.as_ref().is_some_and(|path| {
        std::fs::File::open(path)
            .ok()
            .and_then(|file| {
                let size_ok = file.metadata().is_ok_and(|m| m.len() == header.size_bytes);
                size_ok
                    .then(|| aether_crypto::blake3_hex_reader(file).ok())
                    .flatten()
            })
            .is_some_and(|hash| hash == header.blake3_hex)
    });
    let partial = target.as_ref().and_then(|path| {
        if existing_verified {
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
        let want = usize::try_from(remaining.min(COPY_BYTES as u64)).unwrap_or(COPY_BYTES);
        match reader.read(&mut buffer[..want]) {
            Ok(0) => {
                copy_result = Err(anyhow::anyhow!(
                    "backup decryption failed: wrong passphrase or corrupt file"
                ));
                break;
            }
            Ok(read) => {
                hasher.update(&buffer[..read]);
                if let Some(file) = file.as_mut()
                    && let Err(e) = file.write_all(&buffer[..read])
                {
                    copy_result = Err(e.into());
                    break;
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
            // Replace an unverified existing file (see above);
            // rename alone does not overwrite everywhere.
            if target.exists() {
                std::fs::remove_file(&target)?;
            }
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
#[expect(clippy::too_many_lines)] // one cohesive flow; splitting hurts locality
fn scan<R: Read>(
    reader: R,
    passphrase: &str,
    data_dir: Option<&Path>,
    // Where restored media would land, for the space estimate
    // only: files already there are not rewritten. Distinct
    // from `data_dir`, which actually writes — the preview
    // pass probes without writing anything.
    probe_dir: Option<&Path>,
    mut row_writer: Option<&mut BackupRowWriter<'_>>,
    expected: Option<&ExpectedBackup>,
) -> anyhow::Result<ScanOutcome> {
    let mut reader = ChunkReader::new(reader, passphrase)?;
    let mut meta: Option<BackupMeta> = None;
    let mut restored: HashMap<String, String> = HashMap::new();
    // Summary counters count only rows restore will write
    // (post never-export filter); file counters count every
    // row in the stream for the End-record verification.
    let (mut records, mut contacts, mut conversations, mut messages) = (0u64, 0u64, 0u64, 0u64);
    let (mut file_records, mut file_contacts, mut file_conversations, mut file_messages) =
        (0u64, 0u64, 0u64, 0u64);
    let (mut media_files, mut media_bytes) = (0u64, 0u64);
    let mut media_bytes_to_write = 0u64;
    let mut counted_media: HashSet<String> = HashSet::new();
    let mut row_bytes = 0u64;
    let mut saw_settings_row = false;
    let mut reg_lock = None;
    let mut phase = 0u8; // 0 = meta, 1 = media, 2 = rows, 3 = done
    loop {
        let Some((record_type, payload_len)) = read_record_header(&mut reader)? else {
            anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
        };
        match record_type {
            RECORD_META if phase == 0 => {
                // Import-side never-export scrub: an old
                // archive's meta settings still carry the TURN
                // URL/username/credential; they must not be
                // restored onto this device.
                let mut meta_json: serde_json::Value =
                    serde_json::from_slice(&read_payload(&mut reader, payload_len)?)?;
                aether_store::scrub_archive_row(&mut meta_json);
                let parsed: BackupMeta = serde_json::from_value(meta_json)?;
                if parsed.version == 0 || parsed.version > crate::BACKUP_VERSION {
                    anyhow::bail!("unsupported backup version {}", parsed.version);
                }
                if let Some(expected) = expected {
                    expected.check_meta(&parsed)?;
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
                let header_len = u64::from(u32::from_be_bytes(header_len));
                if 4 + header_len > payload_len {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                let header: MediaHeader =
                    serde_json::from_slice(&read_payload(&mut reader, header_len)?)?;
                if Some(payload_len)
                    != 4_u64
                        .checked_add(header_len)
                        .and_then(|n| n.checked_add(header.size_bytes))
                {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                // Space accounting before the bytes stream:
                // count each distinct target once, and not at
                // all when the file already sits in downloads/
                // (consume_media then writes nothing).
                let target = probe_dir
                    .or(data_dir)
                    .and_then(|dir| restored_media_path(dir, &header));
                let count_key = target.as_ref().map_or_else(
                    || header.blake3_hex.clone(),
                    |path| path.to_string_lossy().into_owned(),
                );
                if counted_media.insert(count_key)
                    && !target.as_ref().is_some_and(|path| path.exists())
                {
                    media_bytes_to_write = media_bytes_to_write
                        .saturating_add(header.size_bytes)
                        .saturating_add(4096);
                }
                if let Some(path) = consume_media(&mut reader, &header, data_dir)? {
                    restored.insert(header.blake3_hex.clone(), path);
                }
                media_files = media_files.checked_add(1).ok_or_else(|| {
                    anyhow::anyhow!("backup decryption failed: wrong passphrase or corrupt file")
                })?;
                media_bytes = media_bytes.checked_add(header.size_bytes).ok_or_else(|| {
                    anyhow::anyhow!("backup decryption failed: wrong passphrase or corrupt file")
                })?;
            }
            RECORD_ROW if phase == 1 || phase == 2 => {
                phase = 2;
                row_bytes = row_bytes.saturating_add(payload_len);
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
                // Import-side never-export filter: rows from an
                // old/hostile archive (push_state private keys,
                // app_lock_pin, linked-device book, …) are
                // dropped — not counted in the summary, not
                // written. The store writer drops them too;
                // filtering here keeps preview counts honest.
                let allowed = aether_store::archive_row_allowed(table, key);
                let overflow = || {
                    anyhow::anyhow!("backup decryption failed: wrong passphrase or corrupt file")
                };
                match table {
                    "contacts" => {
                        file_contacts = file_contacts.checked_add(1).ok_or_else(overflow)?;
                    }
                    "conversations" => {
                        file_conversations =
                            file_conversations.checked_add(1).ok_or_else(overflow)?;
                    }
                    "messages" => {
                        file_messages = file_messages.checked_add(1).ok_or_else(overflow)?;
                    }
                    _ => {}
                }
                file_records = file_records.checked_add(1).ok_or_else(overflow)?;
                if allowed {
                    match table {
                        "contacts" => {
                            contacts = contacts.checked_add(1).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "backup decryption failed: wrong passphrase or corrupt file"
                                )
                            })?;
                        }
                        "conversations" => {
                            conversations = conversations.checked_add(1).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "backup decryption failed: wrong passphrase or corrupt file"
                                )
                            })?;
                        }
                        "messages" => {
                            messages = messages.checked_add(1).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "backup decryption failed: wrong passphrase or corrupt file"
                                )
                            })?;
                        }
                        "settings" => saw_settings_row = true,
                        "app_state"
                            if key == registration_lock_app::APP_STATE_REGISTRATION_LOCK =>
                        {
                            reg_lock = serde_json::from_slice::<RegistrationLockRecord>(json)
                                .ok()
                                .filter(RegistrationLockRecord::gates_registration);
                        }
                        _ => {}
                    }
                    records = records.checked_add(1).ok_or_else(|| {
                        anyhow::anyhow!(
                            "backup decryption failed: wrong passphrase or corrupt file"
                        )
                    })?;
                }
                if allowed && let Some(writer) = row_writer.as_mut() {
                    if table == "media" {
                        // Repoint at the file restored in this
                        // pass, or clear the path: an
                        // archive-supplied local_path is the
                        // exporting device's filesystem layout
                        // and is never trusted, even when a
                        // coincidentally-existing file sits
                        // there on this device.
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
                            } else {
                                object.insert("local_path".to_string(), serde_json::Value::Null);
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
                let file_observed = BackupEnd {
                    records: file_records,
                    contacts: file_contacts,
                    conversations: file_conversations,
                    messages: file_messages,
                    media_files,
                    media_bytes,
                };
                if end != file_observed {
                    anyhow::bail!("backup decryption failed: wrong passphrase or corrupt file");
                }
                if let Some(expected) = expected {
                    let summary_observed = BackupEnd {
                        records,
                        contacts,
                        conversations,
                        messages,
                        media_files,
                        media_bytes,
                    };
                    expected.check_end(&summary_observed, reg_lock.as_ref())?;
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
            contacts: usize::try_from(contacts).unwrap_or(usize::MAX),
            conversations: usize::try_from(conversations).unwrap_or(usize::MAX),
            messages: usize::try_from(messages).unwrap_or(usize::MAX),
            records: usize::try_from(records).unwrap_or(usize::MAX),
            media_files: usize::try_from(media_files).unwrap_or(usize::MAX),
            media_bytes,
        },
        extra: meta.extra,
        settings: meta.settings,
        saw_settings_row,
        reg_lock,
        space: estimate_restore_space(media_bytes_to_write, row_bytes, records, messages),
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
    let outcome = scan(reader, passphrase, None, None, None, None)?;
    Ok((outcome.summary, outcome.reg_lock))
}

/// As [`inspect_streaming`], plus the restore space estimate
/// probed against `data_dir` (media already in `downloads/`
/// excluded). The preview pass writes nothing.
///
/// # Errors
///
/// As [`inspect_streaming`].
pub(crate) fn inspect_streaming_for_restore<R: Read>(
    reader: R,
    passphrase: &str,
    data_dir: &Path,
) -> anyhow::Result<(
    BackupSummary,
    Option<RegistrationLockRecord>,
    RestoreSpaceEstimate,
)> {
    let outcome = scan(reader, passphrase, None, Some(data_dir), None, None)?;
    Ok((outcome.summary, outcome.reg_lock, outcome.space))
}

/// Restore a v4 backup stream: media files stream to
/// `<data_dir>/downloads/` hash-verified, then rows stream into
/// one store transaction that replaces current data. A failure
/// anywhere rolls the store back untouched. When `expected`
/// is set (the preview→confirm path), the stream must still be
/// the previewed backup — see [`ExpectedBackup`].
///
/// # Errors
///
/// Returns an error if the stream is malformed, truncated, the
/// passphrase is wrong, or the file changed since preview.
pub(crate) fn apply_streaming<R: Read>(
    store: &Store,
    reader: R,
    passphrase: &str,
    data_dir: Option<&Path>,
    expected: Option<&ExpectedBackup>,
) -> anyhow::Result<BackupSummary> {
    // Free-space pre-check before the transaction (and before
    // any media file) when the preview bound an estimate.
    if let (Some(dir), Some(expected)) = (data_dir, expected) {
        ensure_restore_space(dir, expected.space_estimate())?;
    }
    let mut outcome: Option<ScanOutcome> = None;
    store
        .import_backup_rows(true, |writer| -> anyhow::Result<()> {
            outcome = Some(scan(
                reader,
                passphrase,
                data_dir,
                data_dir,
                Some(writer),
                expected,
            )?);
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
        Ok(()) => Ok(&magic == MAGIC || &magic == MAGIC_V5),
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
        Store::open(dir.join("store.redb"), zeroize::Zeroizing::new([7u8; 32])).unwrap()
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
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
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
        assert!(bytes.starts_with(MAGIC_V5));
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
            None,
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
    #[expect(clippy::too_many_lines)] // export + legacy-import filter proof in one fixture
    fn archive_filter_export_and_old_archive_import() {
        // Export: device-bound rows/fields never enter the
        // stream. Import of a hand-built pre-filter archive:
        // the same rows/fields are dropped/scrubbed on restore
        // and preview counts are the post-filter totals.
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        let mut settings = SettingsRecord {
            display_name: "Me".to_string(),
            turn_url: "turn:turn.example.org:3478".to_string(),
            turn_username: "TURN-USERNAME-MARKER".to_string(),
            ..SettingsRecord::default()
        };
        settings.turn_credential = "TURN-CREDENTIAL-MARKER".into();
        store.put_settings(&settings).unwrap();
        store
            .put_contact(&aether_store::ContactRecord {
                peer_id: "peer-1".to_string(),
                display_name: "Peer One".to_string(),
                safety_number: None,
                verified: false,
                blocked: false,
                push_endpoint: Some("yzpush1;fcm=PEER-PUSH-ENDPOINT-MARKER".to_string()),
                created_millis: 1,
            })
            .unwrap();
        for (key, marker) in [
            ("push_state", "OWN-PUSH-STATE-MARKER"),
            ("app_lock_pin", "APP-LOCK-PIN-VERIFIER-MARKER"),
            ("linked_devices", "LINKED-DEVICE-ID-AND-NAME-MARKER"),
            ("known_peers", "peer-blob"),
        ] {
            store.put_app_state(key, &marker.to_string()).unwrap();
        }
        let mut bytes = Vec::new();
        let summary = export_streaming(
            &store,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes,
        )
        .unwrap();
        // Exact: settings + contact + known_peers.
        assert_eq!(summary.records, 3);
        assert_eq!(summary.contacts, 1);

        let dir2 = tempfile::tempdir().unwrap();
        let store2 = test_store(dir2.path());
        let restored = apply_streaming(
            &store2,
            Cursor::new(&bytes),
            "correct horse battery",
            Some(dir2.path()),
            None,
        )
        .unwrap();
        assert_eq!(restored.records, 3);
        assert_eq!(store2.settings().unwrap().turn_url, "");
        assert_eq!(store2.settings().unwrap().turn_username, "");
        assert_eq!(store2.settings().unwrap().turn_credential, "");
        assert_eq!(
            store2.get_contact("peer-1").unwrap().unwrap().push_endpoint,
            None
        );
        for key in ["push_state", "app_lock_pin", "linked_devices"] {
            assert!(
                store2.get_app_state::<String>(key).unwrap().is_none(),
                "{key} must not be restored"
            );
        }
        assert_eq!(
            store2
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );

        // Hand-built pre-filter archive: meta carries TURN,
        // rows carry push_state + a contact push endpoint.
        let meta = BackupMeta {
            version: crate::BACKUP_VERSION,
            created_at_millis: 42,
            identity: identity().to_hex(),
            settings,
            extra: ExtraSettings::default(),
        };
        let row = |table: &str, key: &str, json: &str| {
            let mut payload = Vec::new();
            payload.extend_from_slice(&u16::try_from(table.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(table.as_bytes());
            payload.extend_from_slice(&u32::try_from(key.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(key.as_bytes());
            payload.extend_from_slice(json.as_bytes());
            payload
        };
        let mut old = Vec::new();
        let mut out = ChunkWriter::new(&mut old, "correct horse battery").unwrap();
        write_record(&mut out, RECORD_META, &serde_json::to_vec(&meta).unwrap()).unwrap();
        write_record(
            &mut out,
            RECORD_ROW,
            &row("app_state", "push_state", "\"OWN-PUSH-STATE-MARKER\""),
        )
        .unwrap();
        write_record(
            &mut out,
            RECORD_ROW,
            &row(
                "contacts",
                "peer-1",
                "{\"peer_id\":\"peer-1\",\"display_name\":\"Peer One\",\"safety_number\":null,\"verified\":false,\"blocked\":false,\"push_endpoint\":\"yzpush1;fcm=PEER-PUSH-ENDPOINT-MARKER\",\"created_millis\":1}",
            ),
        )
        .unwrap();
        write_record(
            &mut out,
            RECORD_ROW,
            &row("app_state", "known_peers", "\"peer-blob\""),
        )
        .unwrap();
        let end = BackupEnd {
            records: 3,
            contacts: 1,
            conversations: 0,
            messages: 0,
            media_files: 0,
            media_bytes: 0,
        };
        write_record(&mut out, RECORD_END, &serde_json::to_vec(&end).unwrap()).unwrap();
        out.finish().unwrap();

        // Preview counts are post-filter: contact + known_peers.
        let (preview, _) = inspect_streaming(Cursor::new(&old), "correct horse battery").unwrap();
        assert_eq!(preview.records, 2);
        assert_eq!(preview.contacts, 1);
        let expected =
            ExpectedBackup::from_preview(&preview, None, estimate_restore_space(0, 0, 0, 0));
        let dir3 = tempfile::tempdir().unwrap();
        let store3 = test_store(dir3.path());
        let restored = apply_streaming(
            &store3,
            Cursor::new(&old),
            "correct horse battery",
            Some(dir3.path()),
            Some(&expected),
        )
        .unwrap();
        assert_eq!(restored.records, 2);
        assert!(
            store3
                .get_app_state::<String>("push_state")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store3.get_contact("peer-1").unwrap().unwrap().push_endpoint,
            None
        );
        // Meta settings were scrubbed on import (no settings
        // row in the old archive, so meta settings apply).
        assert_eq!(store3.settings().unwrap().turn_credential, "");
        assert_eq!(store3.settings().unwrap().turn_url, "");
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
                Some(dir.path()),
                None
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

    #[test]
    fn apply_bound_to_preview_rejects_swapped_file() {
        // Preview backup A, then the file at the picked path is
        // replaced by backup B (same passphrase): confirm must
        // refuse and leave the store untouched, not restore B
        // under A's preview / registration-lock gate.
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        store
            .put_app_state("known_peers", &"original".to_string())
            .unwrap();
        let mut bytes_a = Vec::new();
        export_streaming(
            &store,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes_a,
        )
        .unwrap();
        let (summary_a, reg_lock_a) =
            inspect_streaming(Cursor::new(&bytes_a), "correct horse battery").unwrap();
        let expected = ExpectedBackup::from_preview(
            &summary_a,
            reg_lock_a.as_ref(),
            estimate_restore_space(0, 0, 0, 0),
        );

        let dir_b = tempfile::tempdir().unwrap();
        let store_b = test_store(dir_b.path());
        store_b
            .put_app_state("known_peers", &"swapped".to_string())
            .unwrap();
        let mut bytes_b = Vec::new();
        export_streaming(
            &store_b,
            &identity(),
            &ExtraSettings::default(),
            "correct horse battery",
            &mut bytes_b,
        )
        .unwrap();
        let err = apply_streaming(
            &store,
            Cursor::new(&bytes_b),
            "correct horse battery",
            Some(dir.path()),
            Some(&expected),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("changed since it was previewed"),
            "unexpected error: {err}"
        );
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("original")
        );
        // The previewed file itself still applies cleanly.
        apply_streaming(
            &store,
            Cursor::new(&bytes_a),
            "correct horse battery",
            Some(dir.path()),
            Some(&expected),
        )
        .unwrap();
    }

    #[test]
    fn read_payload_claimed_length_does_not_allocate() {
        // A claimed multi-gigabyte record over a 3-byte stream
        // must fail on the missing bytes, not try to allocate
        // the claim first.
        let mut short = Cursor::new(vec![1u8, 2, 3]);
        assert!(read_payload(&mut short, u64::MAX).is_err());
        let mut exact = Cursor::new(vec![1u8, 2, 3]);
        assert_eq!(&*read_payload(&mut exact, 3).unwrap(), &[1, 2, 3]);
    }

    #[test]
    fn restore_space_estimate_covers_media_store_and_margin() {
        let estimate = estimate_restore_space(1_000_000_000, 10_000_000, 5_000, 4_000);
        assert_eq!(estimate.media_bytes_to_write, 1_000_000_000);
        // Store: rows x4 + per-message/per-record + 1 MiB base.
        assert!(estimate.store_bytes > 40_000_000);
        // Required adds at least the 2 MiB margin floor.
        assert!(
            estimate.required_bytes
                >= estimate.media_bytes_to_write + estimate.store_bytes + 2 * 1024 * 1024
        );
        // Saturates instead of wrapping on absurd inputs.
        let huge = estimate_restore_space(u64::MAX, u64::MAX, u64::MAX, u64::MAX);
        assert_eq!(huge.required_bytes, u64::MAX);
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1_500_000), "1.5 MB");
        assert_eq!(format_bytes(2_000_000_000), "2.0 GB");
    }

    #[test]
    fn ensure_restore_space_refuses_only_provable_shortfall() {
        let dir = tempfile::tempdir().unwrap();
        // A real directory on a real filesystem: the probe
        // answers on unix/windows and free space is positive.
        #[cfg(any(unix, windows))]
        assert!(available_space_bytes(dir.path()).is_some_and(|free| free > 0));
        // A not-yet-created data dir probes its ancestor.
        #[cfg(any(unix, windows))]
        assert!(available_space_bytes(&dir.path().join("nope/deeper")).is_some());
        // Tiny restore fits anywhere the probe can see.
        ensure_restore_space(dir.path(), estimate_restore_space(0, 0, 0, 0)).unwrap();
        // An impossible restore is refused before anything is
        // written, with both figures in the message.
        let impossible = RestoreSpaceEstimate {
            media_bytes_to_write: u64::MAX / 2,
            store_bytes: 0,
            required_bytes: u64::MAX / 2,
        };
        #[cfg(any(unix, windows))]
        {
            let err = ensure_restore_space(dir.path(), impossible).unwrap_err();
            assert!(
                err.to_string().contains("not enough free space"),
                "unexpected error: {err}"
            );
            assert!(restore_space_shortfall(dir.path(), impossible).is_some());
        }
    }

    #[test]
    fn inspect_for_restore_excludes_media_already_downloaded() {
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        let media_bytes = vec![7u8; 100_000];
        let media_path = dir.path().join("photo.jpg");
        std::fs::write(&media_path, &media_bytes).unwrap();
        let hash = aether_crypto::blake3_hex(&media_bytes);
        store
            .put_media(&aether_store::MediaRecord {
                id: "media-1".to_string(),
                kind: "photo".to_string(),
                file_name: Some("photo.jpg".to_string()),
                mime_type: Some("image/jpeg".to_string()),
                size_bytes: media_bytes.len() as u64,
                blake3_hex: hash.clone(),
                local_path: Some(media_path.to_string_lossy().into_owned()),
            })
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

        // Fresh device: the media file must be written.
        let fresh = tempfile::tempdir().unwrap();
        let (_, _, estimate) = inspect_streaming_for_restore(
            Cursor::new(&bytes),
            "correct horse battery",
            fresh.path(),
        )
        .unwrap();
        assert_eq!(
            estimate.media_bytes_to_write,
            media_bytes.len() as u64 + 4096
        );

        // Same file already in downloads/ under its restored
        // name: restore writes nothing for it.
        let target = media_target_path(fresh.path(), &hash, Some("photo.jpg")).unwrap();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, &media_bytes).unwrap();
        let (_, _, estimate) = inspect_streaming_for_restore(
            Cursor::new(&bytes),
            "correct horse battery",
            fresh.path(),
        )
        .unwrap();
        assert_eq!(estimate.media_bytes_to_write, 0);
    }
}
