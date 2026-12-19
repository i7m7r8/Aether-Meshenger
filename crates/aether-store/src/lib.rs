#![expect(clippy::result_large_err)]
//! Local-first encrypted storage for aether.
//!
//! `clippy::result_large_err` is allowed crate-wide: the error type
//! wraps `redb::TransactionError`, which is inherently ~160 bytes,
//! and boxing it would churn every store API for no benefit.
//!
//! Storage is a `redb` 5 database (file format v3) on the local
//! device. A format-v2 file written by redb 2.6 is rejected with
//! an explicit migration error; the one-time
//! `Database::upgrade()` under redb 2.6 converts it in place.
//! Values are
//! ChaCha20-Poly1305 encrypted with a 32-byte database key *before*
//! they are written to redb, so the file on disk is not plaintext.
//! Keys (ids) are not secret and are stored in clear; the
//! word/trigram/typo search indexes hold only hashes keyed
//! by store-key subkeys, so the file alone does not reveal
//! the message vocabulary.
//!
//! The database key itself is the caller's responsibility:
//! `open_with_passphrase` derives it with Argon2id and a per-database
//! random salt stored in the store header (audit C5), and in
//! production an explicit key should be kept in the OS keychain.
//! Keychain integration (macOS Keychain / Windows DPAPI /
//! Linux Secret Service) is not wired here — `Store::open` takes the key
//! explicitly so the caller can see exactly where it comes from.

pub mod emoji_sets;
pub mod records;
pub mod smart_search;
pub mod store;

pub use records::{
    ContactRecord, ConversationRecord, GroupRecord, MediaRecord, MessageRecord,
    PendingGroupDeliveryRecord, PendingReactionRecord, PollRecord, PollVoteRecord, ReactionRecord,
    SettingsRecord,
};
pub use smart_search::{
    OwnedScoredMessage, ParsedQuery, ScoreBreakdown, ScoredDocument, ScoredMessage, SearchDocument,
    SmartSearchOptions, Snippet, make_snippet, parse_query, rank_documents, rank_messages,
    search_tokens,
};
pub use store::{BackupRowWriter, BackupStreamError, Store};
/// Secret buffers handed across this crate's API boundary are
/// wrapped so they are wiped on drop; re-exported so callers
/// need no direct `zeroize` dependency to name the type.
pub use zeroize::Zeroizing;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The underlying database reported an error.
    #[error("database error: {0}")]
    Database(#[from] redb::DatabaseError),
    /// A redb transaction failed.
    #[error("transaction error: {0}")]
    Transaction(#[from] redb::TransactionError),
    /// A table operation failed.
    #[error("table error: {0}")]
    Table(#[from] redb::TableError),
    /// A storage-level error.
    #[error("storage error: {0}")]
    Storage(#[from] redb::StorageError),
    /// A commit failed.
    #[error("commit error: {0}")]
    Commit(#[from] redb::CommitError),
    /// JSON (de)serialisation failed.
    #[error("serialisation error: {0}")]
    Serde(#[from] serde_json::Error),
    /// A filesystem I/O error (for example creating the data directory).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A record was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// A value failed validation (for example a custom emoji set
    /// with an empty name, a duplicate name, or no emoji).
    #[error("invalid value: {0}")]
    Invalid(String),
    /// Encryption / decryption failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] aether_crypto::CryptoError),
}

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, StoreError>;
