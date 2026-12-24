//! The encrypted redb store.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aether_crypto::aead::{decrypt, derive_key, encrypt};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::TryRng;
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition,
    TableHandle, WriteTransaction,
};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, Zeroizing};

use crate::Result;
use crate::archive_filter::{
    archive_row_allowed, scrub_archive_row, scrub_archive_row_keep_local_path,
};

/// Smart-search index result: candidate message ids plus the
/// per-term rarity weights computed over the filtered universe.
pub(crate) type SmartSearchCandidates = (Vec<String>, std::collections::HashMap<String, i64>);
use crate::records::{
    ContactRecord, ConversationRecord, DagCommitRecord, DagMetaRecord, DraftRecord, EmojiSetRecord,
    GroupRecord, MediaRecord, MessageRecord, PendingGroupDeliveryRecord, PendingReactionRecord,
    PollRecord, ReactionRecord, ScheduledMessageRecord, SettingsRecord, StickerPackRecord,
};

const CONTACTS: TableDefinition<&str, &[u8]> = TableDefinition::new("contacts");
const CONVERSATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("conversations");
const MESSAGES: TableDefinition<&str, &[u8]> = TableDefinition::new("messages");
const GROUPS: TableDefinition<&str, &[u8]> = TableDefinition::new("groups");
const SETTINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("settings");
const MEDIA: TableDefinition<&str, &[u8]> = TableDefinition::new("media");
const REACTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("reactions");
/// Pending reaction deliveries (retry queue, see
/// [`PendingReactionRecord`]).
const PENDING_REACTIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("pending_reactions");
/// Pending per-member copies of group text messages (fan-out
/// queue, see [`PendingGroupDeliveryRecord`]).
const PENDING_GROUP_DELIVERIES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("pending_group_deliveries");
/// Messages scheduled to send later (see
/// [`ScheduledMessageRecord`]).
const SCHEDULED_MESSAGES: TableDefinition<&str, &[u8]> = TableDefinition::new("scheduled_messages");
/// Unsent per-conversation drafts (see [`DraftRecord`]).
const DRAFTS: TableDefinition<&str, &[u8]> = TableDefinition::new("drafts");
/// Installed sticker packs (see [`StickerPackRecord`]).
const STICKER_PACKS: TableDefinition<&str, &[u8]> = TableDefinition::new("sticker_packs");
/// Polls (see [`PollRecord`]): question, options, ballots and
/// closed flag for one poll message, keyed by poll id (= the
/// poll message id).
const POLLS: TableDefinition<&str, &[u8]> = TableDefinition::new("polls");
/// Custom reaction emoji sets (see [`EmojiSetRecord`]), keyed by
/// set id (`"builtin"` for the built-in set).
const EMOJI_SETS: TableDefinition<&str, &[u8]> = TableDefinition::new("emoji_sets");
/// App-layer state blobs (extra settings, known-peer invites,
/// peer public identities, expected fingerprints), keyed by a
/// fixed name per blob. These used to live in plaintext JSON
/// side files (`app-settings.json`, `known-peers.json`,
/// `peer-identities.json`, `peer-fingerprints.json`) next to the
/// database — unencrypted and unMACed (audit C5). They now live
/// here, AEAD-encrypted like every other value, and the app
/// migrates + deletes the legacy files on first load.
const APP_STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("app_state");
// slice3: conversation-DAG commits (`conversation_id:commit_id`
// keys, prefix-scannable per conversation) and per-group DAG
// meta (keyed by app conversation id). Both are value tables:
// AEAD-encrypted, rekeyed and backed up like the rest.
const DAG_COMMITS: TableDefinition<&str, &[u8]> = TableDefinition::new("dag_commits");
const DAG_META: TableDefinition<&str, &[u8]> = TableDefinition::new("dag_meta");
/// The value tables (AEAD-encrypted records) re-encrypted by
/// [`Store::rekey`]. Index tables hold only plaintext ids and
/// hashes, so they are not in this list (the keyed trigram
/// and typo indexes are rebuilt by rekey, not re-encrypted).
const VALUE_TABLES: [TableDefinition<&str, &[u8]>; 17] = [
    CONTACTS,
    CONVERSATIONS,
    MESSAGES,
    GROUPS,
    SETTINGS,
    MEDIA,
    REACTIONS,
    PENDING_REACTIONS,
    PENDING_GROUP_DELIVERIES,
    SCHEDULED_MESSAGES,
    DRAFTS,
    STICKER_PACKS,
    POLLS,
    EMOJI_SETS,
    APP_STATE,
    DAG_COMMITS,
    DAG_META,
];
/// Index: `conversation_id:timestamp:message_id` -> message id.
/// Keys sort by timestamp, so a range scan yields send order.
const MSG_BY_CONV: TableDefinition<&str, &[u8]> = TableDefinition::new("msg_by_conv");
/// Index: `keyed_blake3(word):message_id` ->
/// `message_id\0conversation_id`. The hash is *keyed* with a
/// subkey derived from the store key (v3; v2 used a plain
/// BLAKE3): a plain hash of a single word is
/// dictionary-reversible from the database file alone, so the
/// v2 index leaked the message vocabulary to anyone holding
/// the file. Keying means the index reveals nothing without
/// the store key — and means [`Store::rekey`] must rebuild it
/// under the new subkey, which it does. Carrying the
/// conversation id in the value lets the
/// chat-list search answer "which conversations match?" from the
/// index alone, without decrypting every matching body per
/// keystroke (the conversation id is already plaintext in
/// `msg_by_conv` keys, so this exposes nothing new).
const WORD_INDEX: TableDefinition<&str, &[u8]> = TableDefinition::new("word_index");
/// Marker key in [`STORE_HEADER`] recording that `word_index`
/// holds v3 entries (keyed word hashes, whole-script tokens,
/// conversation-carrying values) and `typo_index` values are
/// the same keyed word hashes. Absent on stores written
/// before v3 (v2 plain-hash entries, or v1 shredded tokens):
/// open rebuilds both indexes once and sets it (see
/// `Store::migrate_word_index_v3`).
const WORD_INDEX_V3_KEY: &str = "word_index_v3";
/// Marker key in [`STORE_HEADER`] recording that legacy
/// pending-reaction rows have been re-keyed to the
/// per-member key (see
/// `Store::migrate_pending_reaction_keys`). Absent on
/// stores written before per-member keys: open re-keys
/// once and sets it, instead of decrypting and scanning
/// the whole pending-reactions table on every open.
const PENDING_REACTION_KEYS_V1_KEY: &str = "pending_reaction_keys_v1";
/// Superseded v2 marker, removed by the v3 rebuild.
const WORD_INDEX_V2_KEY: &str = "word_index_v2";
/// Index: `keyed_blake3(trigram):message_id` ->
/// `message_id\0conversation_id`, one entry per distinct
/// 3-character window of the lowercased body (spaces and
/// punctuation included, so phrase substrings work). This is
/// what lets substring search
/// ([`Store::search_messages_paged`]) intersect posting lists
/// and decrypt only candidates instead of scanning every
/// body. The hash is *keyed* with a subkey derived from the
/// store key: a plain hash of a 3-character string is
/// dictionary-reversible from the database file alone, and
/// overlapping trigrams would reconstruct the message text.
/// Keying means the index reveals nothing without the store
/// key — and means [`Store::rekey`] must rebuild it under
/// the new subkey, which it does in the rekey transaction.
const TRIGRAM_INDEX: TableDefinition<&str, &[u8]> = TableDefinition::new("trigram_index");
/// Marker key in [`STORE_HEADER`] recording that
/// `trigram_index` has been built. Absent on stores written
/// before the index existed: open builds it once and sets it
/// (see `Store::migrate_trigram_index_v1`).
const TRIGRAM_INDEX_V1_KEY: &str = "trigram_index_v1";
/// Index: `keyed_blake3(deletion_variant):blake3(word)` ->
/// `blake3(word)`, one entry per distinct deletion variant
/// of every distinct body token that can typo-match (see
/// `smart_search::typo_index_variants`). This is what lets
/// smart search nominate typo matches without decrypting
/// the whole store: a term within its edit budget of a
/// token always shares a deletion variant with it, so the
/// union of the term variants' entries names every word
/// that could typo-match, and those words' word-index
/// postings nominate the messages; ranking verifies each
/// candidate with the real edit distance.
///
/// Vocabulary-level, not per-message: entries are keyed by
/// word, so a word repeated in a thousand messages carries
/// its variants once (a per-message posting design would
/// multiply index size several-fold — a 7-char token has
/// 29 variants). Removal is conditional for the same
/// reason: a word's variants are dropped only when its
/// last word-index posting goes, so deleted vocabulary
/// does not linger as hashes. Keyed like the trigram
/// index, and for the same reason: short variants (a
/// 4-char token deletes to 3 chars) are
/// dictionary-reversible under a plain hash, and the
/// variant set of a word would reconstruct it. The word
/// hash suffix/value is the same keyed word hash the word
/// index uses, so it is not dictionary-reversible either.
/// Keying means
/// [`Store::rekey`] rebuilds it under the new subkey,
/// which it does in the rekey transaction.
const TYPO_INDEX: TableDefinition<&str, &[u8]> = TableDefinition::new("typo_index");
/// Marker key in [`STORE_HEADER`] recording that
/// `typo_index` has been built. Absent on stores written
/// before the index existed: open builds it once and sets
/// it (see `Store::migrate_typo_index_v1`).
const TYPO_INDEX_V1_KEY: &str = "typo_index_v1";
/// Index: `conversation_id:media_id` -> media id.
const MEDIA_BY_CONV: TableDefinition<&str, &[u8]> = TableDefinition::new("media_by_conv");
/// Index: `blake3_hex:media_id` -> media id, so finding a
/// media record by content hash (sticker packs identify
/// stickers by hash) is a prefix seek instead of decrypting
/// every media record. The hash is the content hash peers
/// already exchange, not a secret, so it needs no keying.
const MEDIA_BY_HASH: TableDefinition<&str, &[u8]> = TableDefinition::new("media_by_hash");
/// Marker key in [`STORE_HEADER`] recording that
/// `media_by_hash` has been built (see
/// `Store::migrate_media_by_hash_v1`).
const MEDIA_BY_HASH_V1_KEY: &str = "media_by_hash_v1";
/// Store header (audit C5/H5): one plaintext record, key
/// [`HEADER_KEY`], holding the key mode, the per-database Argon2id
/// salt + parameters (passphrase mode), and an AEAD key-check canary
/// encrypted under the store key. The canary lets `open` reject a
/// wrong key/passphrase immediately instead of mixing writes under
/// two keys; the salt/parameters are bound into the canary AAD so
/// tampering with them is detected.
const STORE_HEADER: TableDefinition<&str, &[u8]> = TableDefinition::new("store_header");
const HEADER_KEY: &str = "header_v2";
const HEADER_MAGIC: &[u8; 8] = b"AETHDR02";
const HEADER_MODE_EXPLICIT: u8 = 0;
const HEADER_MODE_PASSPHRASE: u8 = 1;
const HEADER_SALT_LEN: usize = 16;
/// Argon2id parameters for new passphrase stores: 64 MiB, t=3, p=1
/// (audit C5; above the 19 MiB/t=2 floor).
const ARGON2_M_KIB: u32 = 65_536;
const ARGON2_T: u32 = 3;
const ARGON2_P: u32 = 1;
const CANARY_PLAINTEXT: &[u8] = b"aether store key check v2";
/// Keys collected per step by the streaming whole-table
/// passes (rekey, one-time index migrations). Only record
/// keys — plaintext ids, already clear in the file — are
/// batched; record plaintext is held one record at a time,
/// so peak memory for those passes is bounded by this many
/// keys plus the largest single record, however large the
/// store grows. A batch (rather than a seek per record)
/// keeps the cursor walk at one range seek per batch.
const STREAM_BATCH_KEYS: usize = 128;

/// The next batch of keys in `table` after `cursor`
/// (exclusive), in key order. The caller processes the
/// batch — including rewriting values under the same keys,
/// as rekey does — then calls again with the batch's last
/// key as the new cursor; an empty batch ends the walk.
/// Keys must not be inserted or removed behind the cursor
/// in a way the walk has to revisit: rekey rewrites values
/// in place, and the index migrations write other tables.
fn next_key_batch(table: &Table<'_, &str, &[u8]>, cursor: Option<&str>) -> Result<Vec<String>> {
    let range = match cursor {
        Some(cursor) => table.range((Bound::Excluded(cursor), Bound::Unbounded))?,
        None => table.range(..)?,
    };
    let mut keys = Vec::with_capacity(STREAM_BATCH_KEYS);
    for item in range {
        let (key, _) = item?;
        keys.push(key.value().to_string());
        if keys.len() == STREAM_BATCH_KEYS {
            break;
        }
    }
    Ok(keys)
}

/// Decrypt one stored value's JSON. The AAD binds the value
/// to its table and key, so a ciphertext moved between
/// records fails here instead of decrypting elsewhere.
fn decrypt_record_json(
    table_name: &str,
    key: &str,
    ciphertext: &[u8],
    store_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut aad = table_name.as_bytes().to_vec();
    aad.push(b':');
    aad.extend_from_slice(key.as_bytes());
    Ok(Zeroizing::new(decrypt(store_key, ciphertext, &aad)?))
}

/// Parsed [`STORE_HEADER`] record.
struct StoreHeader {
    mode: u8,
    salt: [u8; HEADER_SALT_LEN],
    m_kib: u32,
    t: u32,
    p: u32,
    canary: Vec<u8>,
}

impl StoreHeader {
    /// Header prefix (everything except the canary); also the canary
    /// AAD, so mode/salt/parameter tampering fails verification.
    fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + HEADER_SALT_LEN + 12);
        out.extend_from_slice(HEADER_MAGIC);
        out.push(self.mode);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.m_kib.to_le_bytes());
        out.extend_from_slice(&self.t.to_le_bytes());
        out.extend_from_slice(&self.p.to_le_bytes());
        out
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = self.prefix();
        out.extend_from_slice(&self.canary);
        out
    }

    fn decode(bytes: &[u8]) -> crate::Result<Self> {
        let prefix_len = 8 + 1 + HEADER_SALT_LEN + 12;
        if bytes.len() != prefix_len + 12 + CANARY_PLAINTEXT.len() + 16
            || &bytes[..8] != HEADER_MAGIC
            || !matches!(bytes[8], HEADER_MODE_EXPLICIT | HEADER_MODE_PASSPHRASE)
        {
            return Err(crate::StoreError::Invalid("corrupt store header".into()));
        }
        let read_u32 =
            |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4-byte field"));
        Ok(Self {
            mode: bytes[8],
            salt: bytes[9..9 + HEADER_SALT_LEN]
                .try_into()
                .expect("salt field"),
            m_kib: read_u32(9 + HEADER_SALT_LEN),
            t: read_u32(13 + HEADER_SALT_LEN),
            p: read_u32(17 + HEADER_SALT_LEN),
            canary: bytes[prefix_len..].to_vec(),
        })
    }

    /// Build a header whose canary is encrypted under `key`.
    fn sealed(
        mode: u8,
        salt: [u8; HEADER_SALT_LEN],
        m_kib: u32,
        t: u32,
        p: u32,
        key: &[u8; 32],
    ) -> crate::Result<Self> {
        let mut header = Self {
            mode,
            salt,
            m_kib,
            t,
            p,
            canary: Vec::new(),
        };
        header.canary = encrypt(key, CANARY_PLAINTEXT, &header.prefix())?;
        Ok(header)
    }

    /// Whether `key` is the key this header was sealed with.
    fn verify_key(&self, key: &[u8; 32]) -> bool {
        decrypt(key, &self.canary, &self.prefix()).is_ok_and(|plain| plain == CANARY_PLAINTEXT)
    }
}

/// Derive the store key from a passphrase with Argon2id and the
/// per-database random salt (audit C5: replaces the old fast,
/// fixed-salt HKDF derivation). Parameters read from a header are
/// range-checked first, so a tampered header cannot force a huge
/// allocation before the canary check runs.
fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8; HEADER_SALT_LEN],
    m_kib: u32,
    t: u32,
    p: u32,
) -> crate::Result<Zeroizing<[u8; 32]>> {
    // Floor is the OWASP Argon2id minimum (19 MiB, t=2):
    // a header claiming weaker parameters is a downgrade
    // attempt or corruption, never a store this build wrote
    // (new stores use 64 MiB, t=3).
    if !(19_456..=131_072).contains(&m_kib) || !(2..=6).contains(&t) || !(1..=4).contains(&p) {
        return Err(crate::StoreError::Invalid(
            "store header KDF parameters out of range".into(),
        ));
    }
    let params = Params::new(m_kib, t, p, Some(32))
        .map_err(|e| crate::StoreError::Invalid(format!("argon2 parameters rejected: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| crate::StoreError::Invalid(format!("argon2 derivation failed: {e}")))?;
    Ok(key)
}

/// Split text into lowercase search words on whitespace/punctuation.
///
/// Uses the smart-search token rule, not bare `is_alphanumeric`:
/// Bengali vowel signs and hasant are combining marks, so the
/// alphanumeric split shredded স্কুলে into fragments no whole-word
/// query could ever match (and bloated the index with them).
fn tokenize(text: &str) -> Vec<String> {
    let mut words: Vec<String> = crate::smart_search::search_tokens(text);
    words.sort();
    words.dedup();
    words
}

/// Index key for one message in the conversation index.
fn conv_index_key(message: &MessageRecord) -> String {
    format!(
        "{}:{:020}:{}",
        message.conversation_id, message.sent_millis, message.id
    )
}

/// Subkey for the word index hashes, derived from the
/// store key so the index is useless without it (see
/// [`WORD_INDEX`]). Wiped on drop like every key copy.
fn word_index_subkey(store_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_key(store_key, b"aether store", b"aether word index v3")
}

/// Keyed hash of one token: the `word_index` key prefix and
/// the `typo_index` word identifier. Never a plain hash —
/// that is dictionary-reversible from the file alone.
fn word_hash(word: &str, subkey: &[u8; 32]) -> String {
    aether_crypto::hash::blake3_keyed_hex(subkey, word.as_bytes())
}

/// Index keys for the words in a message body.
fn word_index_keys(message: &MessageRecord, subkey: &[u8; 32]) -> Vec<String> {
    tokenize(&message.body)
        .into_iter()
        .map(|word| format!("{}:{}", word_hash(&word, subkey), message.id))
        .collect()
}

/// `word_index` value for one message: `message_id\0conversation_id`.
fn word_index_value(message: &MessageRecord) -> String {
    format!("{}\0{}", message.id, message.conversation_id)
}

/// Parse a `word_index` value into `(message_id, conversation_id)`.
/// A legacy v1 value is the bare message id; its conversation is
/// empty here and the caller resolves it from the record (the
/// open-time v2 rebuild rewrites every entry, so legacy values
/// only survive if that rebuild has not run yet).
fn parse_word_index_value(value: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(value);
    match text.split_once('\0') {
        Some((id, conversation)) => (id.to_string(), conversation.to_string()),
        None => (text.into_owned(), String::new()),
    }
}

/// Subkey for the trigram index hashes, derived from the
/// store key so the index is useless without it (see
/// [`TRIGRAM_INDEX`]). Wiped on drop like every key copy.
fn trigram_index_subkey(store_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_key(store_key, b"aether store", b"aether trigram index v1")
}

/// Distinct keyed hashes of every 3-character window of
/// `lowercased` (already lowercased by the caller — the same
/// normalisation substring search applies to bodies and
/// needles, so a needle's trigrams are a subset of a
/// matching body's). Windows are over `char`s, not bytes or
/// graphemes: Bengali combining marks are chars of their
/// own, and both sides window identically, so matching is
/// exact regardless. Fewer than 3 chars yields no hashes —
/// such needles cannot use the index and fall back to the
/// streaming scan. Duplicate windows are hashed once.
fn trigram_hashes(lowercased: &str, subkey: &[u8; 32]) -> Vec<String> {
    let mut seen: std::collections::HashSet<[char; 3]> = std::collections::HashSet::new();
    let mut hashes: Vec<String> = Vec::new();
    let mut window: [char; 3] = ['\0'; 3];
    let mut filled = 0usize;
    for c in lowercased.chars() {
        if filled < 3 {
            window[filled] = c;
            filled += 1;
        } else {
            window = [window[1], window[2], c];
        }
        if filled == 3 && seen.insert(window) {
            let trigram: String = window.iter().collect();
            hashes.push(aether_crypto::hash::blake3_keyed_hex(
                subkey,
                trigram.as_bytes(),
            ));
        }
    }
    hashes
}

/// Index keys for the trigrams in a message body.
fn trigram_index_keys(message: &MessageRecord, subkey: &[u8; 32]) -> Vec<String> {
    trigram_hashes(
        &crate::smart_search::normalize_search_text(&message.body.to_lowercase()),
        subkey,
    )
    .into_iter()
    .map(|hash| format!("{hash}:{}", message.id))
    .collect()
}

/// Subkey for the typo index hashes, derived from the
/// store key so the index is useless without it (see
/// [`TYPO_INDEX`]). Wiped on drop like every key copy.
fn typo_index_subkey(store_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_key(store_key, b"aether store", b"aether typo index v1")
}

/// The keyed subkeys of the derived search indexes,
/// derived together wherever message indexes are written
/// so no path can maintain one index and forget the other.
struct IndexSubkeys {
    word: Zeroizing<[u8; 32]>,
    trigram: Zeroizing<[u8; 32]>,
    typo: Zeroizing<[u8; 32]>,
}

impl IndexSubkeys {
    fn derive(store_key: &[u8; 32]) -> Self {
        Self {
            word: word_index_subkey(store_key),
            trigram: trigram_index_subkey(store_key),
            typo: typo_index_subkey(store_key),
        }
    }
}

/// Typo-index entries for one token: `(key, word_hash)`
/// per distinct deletion variant, empty when the token
/// can never typo-match.
fn typo_token_entries(token: &str, subkeys: &IndexSubkeys) -> Vec<(String, String)> {
    let word_hash = word_hash(token, &subkeys.word);
    crate::smart_search::typo_index_variants(token)
        .into_iter()
        .map(|variant| {
            (
                format!(
                    "{}:{word_hash}",
                    aether_crypto::hash::blake3_keyed_hex(&subkeys.typo, variant.as_bytes())
                ),
                word_hash.clone(),
            )
        })
        .collect()
}

/// Typo-index entries for every distinct token in a
/// message body. Idempotent across messages holding the
/// same token: same key, same value.
fn typo_index_entries(message: &MessageRecord, subkeys: &IndexSubkeys) -> Vec<(String, String)> {
    tokenize(&message.body)
        .iter()
        .flat_map(|token| typo_token_entries(token, subkeys))
        .collect()
}

/// Whether `body` contains the already-trimmed, already-
/// lowercased `needle` — the exact substring-search
/// predicate, shared by the trigram-candidate verification
/// and the short-needle streaming scan so both paths return
/// identical results. ASCII bodies match case-insensitively
/// in place, no lowercased copy.
fn body_contains_needle(body: &str, needle: &str) -> bool {
    if body.is_ascii() && needle.is_ascii() {
        body.as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        crate::smart_search::normalize_search_text(&body.to_lowercase()).contains(needle)
    }
}

/// Local-first encrypted store.
///
/// Values are AEAD-encrypted with `key` before being written; the
/// database file therefore contains no plaintext message bodies.
/// The AAD for each value is `table_name || ":" || key`, so a value
/// cannot be moved between tables/keys without detection.
///
/// The key lives behind an `RwLock`: ordinary operations hold
/// a shared read guard for the whole operation (so parallel
/// reads decrypt in parallel instead of serialising on one
/// mutex — redb itself already serialises writers), and
/// [`Store::rekey`] holds the exclusive write guard for the
/// whole migration, so a value is never encrypted with a key
/// that a concurrent rekey has already replaced.
///
/// Index tables (`msg_by_conv`, `word_index`, `trigram_index`,
/// `typo_index`,
/// `media_by_conv`) hold only ids, timestamps and hashes of
/// words/trigrams — never message text —
/// so lookups by conversation, word and media do not scan whole tables.
pub struct Store {
    db: Database,
    key: std::sync::RwLock<[u8; 32]>,
    /// Database file this store was opened from (see
    /// [`Store::path`]). Retained so callers — diagnostics,
    /// storage accounting, backup/restore checks — can ask the
    /// store itself instead of tracking the path separately and
    /// risking it drifting from the file actually open.
    path: PathBuf,
    /// Bumped after every successful contact write/delete
    /// and backup restore (see [`Store::contacts_generation`]).
    contacts_generation: AtomicU64,
    /// Process-unique id of this open instance (see
    /// [`Store::instance_id`]): cache keys pair it with a
    /// generation so a reopened store at the same path can
    /// never alias the previous instance's cached blobs.
    instance_id: u64,
    /// Bumped after every successful app-state write and
    /// backup restore (see [`Store::app_state_generation`]).
    app_state_generation: AtomicU64,
}

impl Drop for Store {
    /// Wipe the store key when the store closes (logout / app
    /// shutdown / replacement after rekey-restore).
    fn drop(&mut self) {
        self.key
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .zeroize();
    }
}

impl Store {
    /// Shared-lock the store key for the duration of one
    /// ordinary operation, recovering the value if a previous
    /// holder panicked. Holders must not call back into
    /// `Store` methods that lock again while holding it.
    fn lock_key(&self) -> std::sync::RwLockReadGuard<'_, [u8; 32]> {
        self.key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Exclusive-lock the store key: rekey and the
    /// open-with-passphrase key installation, which must
    /// exclude every concurrent operation.
    fn lock_key_write(&self) -> std::sync::RwLockWriteGuard<'_, [u8; 32]> {
        self.key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Open (or create) a store at `path` with an explicit 32-byte key.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn open(path: impl AsRef<Path>, key: Zeroizing<[u8; 32]>) -> Result<Self> {
        // The key is taken by value so the caller's copy is
        // wiped on drop here; the store keeps its own copy
        // under its lock. Internal helpers only borrow it.
        let store = Self::open_unverified(path, &key)?;
        store.verify_or_seal_header(&key)?;
        store.migrate_pending_reaction_keys()?;
        store.migrate_word_index_v3()?;
        store.migrate_media_by_hash_v1()?;
        store.migrate_trigram_index_v1()?;
        store.migrate_typo_index_v1()?;
        drop(key);
        Ok(store)
    }

    /// Path of the database file this store was opened from, as
    /// passed to [`Store::open`] or [`Store::open_with_passphrase`]
    /// (not canonicalised).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current on-disk size of the database file in bytes, for
    /// storage accounting and diagnostics. This is the file
    /// length, so it includes any free pages redb is holding for
    /// reuse, not just live records.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be stat'ed (for
    /// example it was deleted out from under the open store).
    pub fn file_size_bytes(&self) -> Result<u64> {
        Ok(std::fs::metadata(&self.path)?.len())
    }

    /// Open the database file and create tables, without key
    /// verification. Callers must verify/seal the header before
    /// returning the store to anyone.
    fn open_unverified(path: impl AsRef<Path>, key: &Zeroizing<[u8; 32]>) -> Result<Self> {
        static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            // A directory we create for the store is private
            // (0700 on Unix); an existing directory is the
            // caller's and is left exactly as found.
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
        // redb 5 reads/writes file format v3 only. A database
        // written by redb 2.6 (format v2, the version this crate
        // used before the 5.0.1 migration) fails here with
        // `UpgradeRequired` — surface that as an explicit,
        // actionable error instead of a bare database error, and
        // never silently recreate over the user's data. The
        // one-time fix is `Database::upgrade()` under redb 2.6,
        // after which the file opens here unchanged (proven by
        // `redb_v2_file_rejected_then_upgraded_file_opens`).
        let db = Database::create(&path).map_err(|err| match err {
            redb::DatabaseError::UpgradeRequired(version) => crate::StoreError::Invalid(format!(
                "store file is redb format v{version}; this build requires format v3 \
                 (run the one-time redb 2.6 Database::upgrade() migration)"
            )),
            other => crate::StoreError::Database(other),
        })?;
        // The values are encrypted, but index keys (ids,
        // timestamps, conversation structure) are not: keep
        // the file owner-only on Unix instead of inheriting a
        // world-readable umask default. Failure is fatal:
        // silently opening world-readable would expose index
        // metadata the encryption is meant to protect.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let store = Self {
            db,
            key: std::sync::RwLock::new(**key),
            path,
            contacts_generation: AtomicU64::new(0),
            instance_id: NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            app_state_generation: AtomicU64::new(0),
        };
        store.init_tables()?;
        Ok(store)
    }

    /// Audit C5/H5 key check for [`Store::open`]: if a header exists,
    /// `key` must open its canary; a legacy headerless database with
    /// records must decrypt one record under `key` (then the header
    /// is sealed); an empty database gets a fresh explicit-key
    /// header. A wrong key is an error here, never a store that
    /// mixes writes under two keys.
    fn verify_or_seal_header(&self, key: &[u8; 32]) -> Result<()> {
        if let Some(header) = self.read_header()? {
            // Canary alone is not enough: a rolled-back old
            // header would pass it while records are sealed
            // under a newer key, and writes would then mix
            // keys. Records must decrypt under this key too.
            if header.verify_key(key)
                && (!self.has_any_record()? || self.key_decrypts_a_record(key)?)
            {
                return Ok(());
            }
            return Err(crate::StoreError::Invalid(
                "wrong store key (key-check canary failed)".into(),
            ));
        }
        if self.has_any_record()? && !self.key_decrypts_a_record(key)? {
            return Err(crate::StoreError::Invalid(
                "wrong store key for existing database".into(),
            ));
        }
        let header =
            StoreHeader::sealed(HEADER_MODE_EXPLICIT, [0u8; HEADER_SALT_LEN], 0, 0, 0, key)?;
        self.write_header(&header)
    }

    fn read_header(&self) -> Result<Option<StoreHeader>> {
        let txn = self.db.begin_read()?;
        let raw = {
            let t = txn.open_table(STORE_HEADER)?;
            t.get(HEADER_KEY)?.map(|v| v.value().to_vec())
        };
        raw.as_deref().map(StoreHeader::decode).transpose()
    }

    fn write_header(&self, header: &StoreHeader) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(STORE_HEADER)?;
            t.insert(HEADER_KEY, header.encode().as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Whether any value table holds a record.
    fn has_any_record(&self) -> Result<bool> {
        let txn = self.db.begin_read()?;
        for table in VALUE_TABLES {
            let t = txn.open_table(table)?;
            if t.iter()?.next().is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `key` decrypts at least one existing record (legacy
    /// headerless-database key check).
    fn key_decrypts_a_record(&self, key: &[u8; 32]) -> Result<bool> {
        let txn = self.db.begin_read()?;
        for table in VALUE_TABLES {
            let mut first: Option<(String, Vec<u8>)> = None;
            {
                let t = txn.open_table(table)?;
                let mut iter = t.iter()?;
                let item = iter.next();
                drop(iter);
                if let Some(item) = item {
                    let (k, v) = item?;
                    first = Some((k.value().to_string(), v.value().to_vec()));
                }
            }
            if let Some((record_key, ciphertext)) = first {
                let mut aad = table.name().as_bytes().to_vec();
                aad.push(b':');
                aad.extend_from_slice(record_key.as_bytes());
                return Ok(decrypt(key, &ciphertext, &aad).is_ok());
            }
        }
        Ok(false)
    }

    /// Open a store with a key derived from a passphrase.
    ///
    /// Audit C5: derivation is Argon2id (64 MiB, t=3) with a
    /// per-database random salt stored in the store header — not the
    /// old fast HKDF with a fixed salt. The passphrase is *not*
    /// stored; losing it loses the database. A wrong passphrase is
    /// rejected by the header canary. A legacy headerless database
    /// created by the old HKDF derivation is migrated in place
    /// (records re-encrypted under the Argon2id key in the same
    /// transaction that seals the new header). A store sealed with
    /// an explicit key is refused here rather than silently
    /// re-derived.
    ///
    /// # Errors
    ///
    /// Returns an error on a wrong passphrase, a corrupt header, or
    /// a store that is not passphrase-protected.
    ///
    /// # Panics
    ///
    /// Panics if the OS random source is unavailable while
    /// generating the salt for a new or migrated store.
    pub fn open_with_passphrase(path: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(crate::StoreError::Invalid(
                "passphrase must not be empty".into(),
            ));
        }
        // Placeholder key; replaced before the store is returned.
        let store = Self::open_unverified(path, &Zeroizing::new([0u8; 32]))?;
        if let Some(header) = store.read_header()? {
            if header.mode != HEADER_MODE_PASSPHRASE {
                return Err(crate::StoreError::Invalid(
                    "store is sealed with an explicit key, not a passphrase".into(),
                ));
            }
            let key =
                derive_passphrase_key(passphrase, &header.salt, header.m_kib, header.t, header.p)?;
            // Same rolled-back-header rule as explicit open:
            // canary alone could pass while records are sealed
            // under a newer key, mixing writes under two keys.
            if !header.verify_key(&key)
                || (store.has_any_record()? && !store.key_decrypts_a_record(&key)?)
            {
                return Err(crate::StoreError::Invalid("wrong passphrase".into()));
            }
            *store.lock_key_write() = *key;
            store.migrate_pending_reaction_keys()?;
            store.migrate_word_index_v3()?;
            store.migrate_media_by_hash_v1()?;
            store.migrate_trigram_index_v1()?;
            store.migrate_typo_index_v1()?;
            return Ok(store);
        }
        // No header: fresh database, or a legacy HKDF-passphrase one.
        let mut salt = [0u8; HEADER_SALT_LEN];
        rand::rngs::SysRng
            .try_fill_bytes(&mut salt)
            .expect("OS random source unavailable");
        let new_key = derive_passphrase_key(passphrase, &salt, ARGON2_M_KIB, ARGON2_T, ARGON2_P)?;
        let header = StoreHeader::sealed(
            HEADER_MODE_PASSPHRASE,
            salt,
            ARGON2_M_KIB,
            ARGON2_T,
            ARGON2_P,
            &new_key,
        )?;
        if !store.has_any_record()? {
            store.write_header(&header)?;
            *store.lock_key_write() = *new_key;
            return Ok(store);
        }
        // Legacy migration: verify the passphrase against the old
        // fixed-salt HKDF key, then rekey + seal header atomically.
        let legacy_key = derive_key(
            passphrase.as_bytes(),
            b"aether store",
            b"aether store key v1",
        );
        if !store.key_decrypts_a_record(&legacy_key)? {
            return Err(crate::StoreError::Invalid("wrong passphrase".into()));
        }
        *store.lock_key_write() = *legacy_key;
        store.rekey_with_header(&new_key, &header)?;
        store.migrate_pending_reaction_keys()?;
        store.migrate_word_index_v3()?;
        store.migrate_media_by_hash_v1()?;
        store.migrate_trigram_index_v1()?;
        store.migrate_typo_index_v1()?;
        Ok(store)
    }

    fn init_tables(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let _ = txn.open_table(CONTACTS)?;
            let _ = txn.open_table(CONVERSATIONS)?;
            let _ = txn.open_table(MESSAGES)?;
            let _ = txn.open_table(GROUPS)?;
            let _ = txn.open_table(SETTINGS)?;
            let _ = txn.open_table(MEDIA)?;
            let _ = txn.open_table(REACTIONS)?;
            let _ = txn.open_table(PENDING_REACTIONS)?;
            let _ = txn.open_table(PENDING_GROUP_DELIVERIES)?;
            let _ = txn.open_table(SCHEDULED_MESSAGES)?;
            let _ = txn.open_table(DRAFTS)?;
            let _ = txn.open_table(STICKER_PACKS)?;
            let _ = txn.open_table(POLLS)?;
            let _ = txn.open_table(EMOJI_SETS)?;
            let _ = txn.open_table(MSG_BY_CONV)?;
            let _ = txn.open_table(WORD_INDEX)?;
            let _ = txn.open_table(TRIGRAM_INDEX)?;
            let _ = txn.open_table(TYPO_INDEX)?;
            let _ = txn.open_table(MEDIA_BY_CONV)?;
            let _ = txn.open_table(MEDIA_BY_HASH)?;
            // APP_STATE was missing here: a fresh store's
            // first `get_app_state` (before any put created
            // the table) failed with a table error instead
            // of answering `None`.
            let _ = txn.open_table(APP_STATE)?;
            // slice3: DAG tables must exist before any
            // VALUE_TABLES read pass (has_any_record/rekey).
            let _ = txn.open_table(DAG_COMMITS)?;
            let _ = txn.open_table(DAG_META)?;
            let _ = txn.open_table(STORE_HEADER)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Write one value, encrypted with the current store key. The
    /// key lock is held for the whole write, so a concurrent
    /// [`Store::rekey`] cannot swap the key between encryption and
    /// commit.
    fn put<T: Serialize>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        key: &str,
        value: &T,
    ) -> Result<()> {
        let guard = self.lock_key();
        self.put_with_key(table, key, value, &guard)
    }

    /// [`put`] with the key supplied by the caller (used by
    /// [`Store::rekey`] and by multi-step writes that must hold one
    /// key for the whole operation).
    fn put_with_key<T: Serialize>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        key: &str,
        value: &T,
        store_key: &[u8; 32],
    ) -> Result<()> {
        let ciphertext = Self::encrypt_value(table, key, value, store_key)?;
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(table)?;
            t.insert(key, ciphertext.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    fn encrypt_value<T: Serialize>(
        table: TableDefinition<&str, &[u8]>,
        key: &str,
        value: &T,
        store_key: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let json = Zeroizing::new(serde_json::to_vec(value)?);
        let mut aad = table.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(key.as_bytes());
        Ok(encrypt(store_key, &json, &aad)?)
    }

    /// Write many values to one table in ONE write
    /// transaction (one fsync'd commit instead of one per
    /// row — redb's default commit fsyncs, so the accept /
    /// keeper chains' serial puts each paid a full commit).
    /// All-or-nothing: a serialise/encrypt error writes
    /// nothing, and the batch is atomic across a crash.
    /// Encryption happens before the transaction opens, so
    /// the single-writer lock is held only for the inserts.
    fn put_many<T: Serialize>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        entries: &[(String, &T)],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let guard = self.lock_key();
        let mut rows = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            rows.push((key, Self::encrypt_value(table, key, value, &guard)?));
        }
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(table)?;
            for (key, ciphertext) in &rows {
                t.insert(key.as_str(), ciphertext.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    fn get<T: DeserializeOwned>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        key: &str,
    ) -> Result<Option<T>> {
        let guard = self.lock_key();
        self.get_with_key(table, key, &guard)
    }

    /// [`get`] with the key supplied by the caller.
    fn get_with_key<T: DeserializeOwned>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        key: &str,
        store_key: &[u8; 32],
    ) -> Result<Option<T>> {
        let txn = self.db.begin_read()?;
        let ciphertext = {
            let t = txn.open_table(table)?;
            t.get(key)?.map(|v| v.value().to_vec())
        };
        let Some(ciphertext) = ciphertext else {
            return Ok(None);
        };
        let mut aad = table.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(key.as_bytes());
        let json = Zeroizing::new(decrypt(store_key, &ciphertext, &aad)?);
        Ok(Some(serde_json::from_slice(&json)?))
    }

    /// The record currently stored under `key`, read inside
    /// an open write transaction — import paths use it to
    /// remove a overwritten record's index entries before
    /// replacing it, so a non-replace restore cannot leave
    /// stale search/media index entries pointing at new
    /// content.
    fn existing_record<T: DeserializeOwned>(
        txn: &WriteTransaction,
        table: TableDefinition<&str, &[u8]>,
        key: &str,
        store_key: &[u8; 32],
    ) -> Result<Option<T>> {
        let ciphertext = {
            let t = txn.open_table(table)?;
            t.get(key)?.map(|v| v.value().to_vec())
        };
        let Some(ciphertext) = ciphertext else {
            return Ok(None);
        };
        let mut aad = table.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(key.as_bytes());
        let json = Zeroizing::new(decrypt(store_key, &ciphertext, &aad)?);
        Ok(Some(serde_json::from_slice(&json)?))
    }

    fn list<T: DeserializeOwned>(&self, table: TableDefinition<&str, &[u8]>) -> Result<Vec<T>> {
        let guard = self.lock_key();
        self.list_with_key(table, &guard)
    }

    /// [`list`] with the key supplied by the caller.
    fn list_with_key<T: DeserializeOwned>(
        &self,
        table: TableDefinition<&str, &[u8]>,
        store_key: &[u8; 32],
    ) -> Result<Vec<T>> {
        let raw = self.list_raw(table, store_key)?;
        let mut result = Vec::with_capacity(raw.len());
        for (_, json) in raw {
            result.push(serde_json::from_slice(&json)?);
        }
        Ok(result)
    }

    /// Every (key, decrypted JSON) pair in a value table, decrypted
    /// with the given key. Used by the `list_*` APIs, whose
    /// return type materialises the table by design — but
    /// decryption streams through the iterator, so the
    /// ciphertext copy of the whole table is never held
    /// alongside the plaintext copy. Whole-store passes
    /// that do not return the records (rekey, index
    /// migrations) do not use this; they walk key batches
    /// and hold one record at a time.
    fn list_raw(
        &self,
        table: TableDefinition<&str, &[u8]>,
        store_key: &[u8; 32],
    ) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        let mut result = Vec::new();
        for item in t.iter()? {
            let (key, ciphertext) = item?;
            let key = key.value();
            let json = decrypt_record_json(table.name(), key, ciphertext.value(), store_key)?;
            result.push((key.to_string(), json));
        }
        Ok(result)
    }

    /// Visit every record in a value table one at a time,
    /// inside an open write transaction, decrypting with
    /// `store_key`. Peak memory is one batch of keys plus
    /// one record, however large the table. `visit` may
    /// write *other* tables in the same transaction (the
    /// index migrations rebuild their index tables this
    /// way); it must not insert or remove keys in the
    /// table being walked. Any error aborts the walk and
    /// the caller drops the transaction uncommitted, so a
    /// half-rebuilt index is never committed.
    fn for_each_record_in_txn<T: DeserializeOwned>(
        txn: &WriteTransaction,
        table: TableDefinition<&str, &[u8]>,
        store_key: &[u8; 32],
        mut visit: impl FnMut(&T) -> Result<()>,
    ) -> Result<()> {
        let t = txn.open_table(table)?;
        let mut cursor: Option<String> = None;
        loop {
            let batch = next_key_batch(&t, cursor.as_deref())?;
            let Some(last) = batch.last() else {
                return Ok(());
            };
            cursor = Some(last.clone());
            for key in &batch {
                let Some(ciphertext) = t.get(key.as_str())? else {
                    continue;
                };
                let json = decrypt_record_json(table.name(), key, ciphertext.value(), store_key)?;
                let record: T = serde_json::from_slice(&json)?;
                visit(&record)?;
            }
        }
    }

    /// Re-encrypt every stored value under `new_key` (for example
    /// when the user sets a passphrase on a store that was created
    /// with a generated key).
    ///
    /// The rewrite streams: inside one write transaction each
    /// table is walked in bounded key batches
    /// (`STREAM_BATCH_KEYS`), and each record is decrypted
    /// with the old key, re-encrypted under the new key and
    /// written back under the same key before the next record
    /// is touched. Peak memory is one batch of keys plus the
    /// largest single record — never the whole store's
    /// plaintext, however large the history. Atomicity does
    /// not depend on decrypting everything first: any failure
    /// (a value that does not decrypt under the current key,
    /// a message record that does not parse for the index
    /// rebuild, a write error) drops the transaction
    /// uncommitted, rolling every table, index and the header
    /// back to the old key, and the in-memory key is swapped
    /// only after the commit succeeds. Index tables hold only
    /// plaintext ids, so they need no re-encryption — except
    /// the word, trigram and typo indexes, whose hashes are
    /// keyed by store-key subkeys: they are cleared and
    /// rebuilt under the new subkeys in the same transaction,
    /// one message at a time as the messages table streams
    /// past.
    ///
    /// # Errors
    ///
    /// Returns an error if any value cannot be decrypted with the
    /// current key or the rewrite fails.
    pub fn rekey(&self, new_key: Zeroizing<[u8; 32]>) -> Result<()> {
        // Rekeying seals an explicit-key header: afterwards the store
        // opens with `new_key` via `Store::open`, and a previous
        // passphrase no longer opens it.
        let header = StoreHeader::sealed(
            HEADER_MODE_EXPLICIT,
            [0u8; HEADER_SALT_LEN],
            0,
            0,
            0,
            &new_key,
        )?;
        let result = self.rekey_with_header(&new_key, &header);
        // Taken by value so the caller's copy wipes here.
        drop(new_key);
        result
    }

    /// [`Store::rekey`] with the header to seal in the same write
    /// transaction as the record rewrite, so a crash cannot leave
    /// records and header sealed under different keys.
    fn rekey_with_header(&self, new_key: &Zeroizing<[u8; 32]>, header: &StoreHeader) -> Result<()> {
        let mut guard = self.lock_key_write();
        let old_key = Zeroizing::new(*guard);
        if *old_key == **new_key {
            // Still seal the supplied header: rekeying a
            // passphrase store to its own derived key must
            // convert it to explicit-key mode, not silently
            // keep the passphrase header.
            let txn = self.db.begin_write()?;
            {
                let mut t = txn.open_table(STORE_HEADER)?;
                t.insert(HEADER_KEY, header.encode().as_slice())?;
            }
            txn.commit()?;
            return Ok(());
        }
        // The word, trigram and typo indexes are keyed by
        // store-key subkeys, so they must be rebuilt under
        // the new key's subkeys or substring and typo search
        // would silently find nothing after the rekey. They
        // are cleared up front and refilled as the messages
        // table streams past below; a failure anywhere drops
        // the transaction, restoring the old indexes with
        // everything else.
        let subkeys = IndexSubkeys::derive(new_key);
        let txn = self.db.begin_write()?;
        {
            let mut word = txn.open_table(WORD_INDEX)?;
            word.retain(|_, _| false)?;
            let mut trigram = txn.open_table(TRIGRAM_INDEX)?;
            trigram.retain(|_, _| false)?;
            let mut typo = txn.open_table(TYPO_INDEX)?;
            typo.retain(|_, _| false)?;
            for table in VALUE_TABLES {
                let is_messages = table.name() == MESSAGES.name();
                let mut t = txn.open_table(table)?;
                let mut cursor: Option<String> = None;
                loop {
                    let batch = next_key_batch(&t, cursor.as_deref())?;
                    let Some(last) = batch.last() else {
                        break;
                    };
                    cursor = Some(last.clone());
                    for key in &batch {
                        // The ciphertext is copied out so the
                        // read guard drops before the insert
                        // rewrites the same key; one record's
                        // ciphertext and plaintext (zeroized on
                        // drop) are the whole footprint.
                        let ciphertext = {
                            let Some(value) = t.get(key.as_str())? else {
                                continue;
                            };
                            value.value().to_vec()
                        };
                        let json = decrypt_record_json(table.name(), key, &ciphertext, &old_key)?;
                        if is_messages {
                            // A message record that does not
                            // parse (which already breaks every
                            // list/search path) fails the
                            // transaction, leaving the store
                            // untouched under the old key.
                            let message: MessageRecord = serde_json::from_slice(&json)?;
                            let value = word_index_value(&message);
                            for index_key in word_index_keys(&message, &subkeys.word) {
                                word.insert(index_key.as_str(), value.as_bytes())?;
                            }
                            for index_key in trigram_index_keys(&message, &subkeys.trigram) {
                                trigram.insert(index_key.as_str(), value.as_bytes())?;
                            }
                            for (index_key, word_hash) in typo_index_entries(&message, &subkeys) {
                                typo.insert(index_key.as_str(), word_hash.as_bytes())?;
                            }
                        }
                        let mut aad = table.name().as_bytes().to_vec();
                        aad.push(b':');
                        aad.extend_from_slice(key.as_bytes());
                        let ciphertext = encrypt(new_key, &json, &aad)?;
                        t.insert(key.as_str(), ciphertext.as_slice())?;
                    }
                }
            }
            {
                let mut t = txn.open_table(STORE_HEADER)?;
                t.insert(HEADER_KEY, header.encode().as_slice())?;
                // The indexes just rebuilt above are current,
                // even if this store predated them.
                t.insert(WORD_INDEX_V3_KEY, b"1".as_slice())?;
                t.insert(TRIGRAM_INDEX_V1_KEY, b"1".as_slice())?;
                t.insert(TYPO_INDEX_V1_KEY, b"1".as_slice())?;
                t.remove(WORD_INDEX_V2_KEY)?;
            }
        }
        txn.commit()?;
        guard.zeroize();
        *guard = **new_key;
        Ok(())
    }

    /// All values stored under keys starting with `prefix` in an
    /// index table (plain, unencrypted values: ids only).
    fn index_values_with_prefix(
        &self,
        table: TableDefinition<&str, &[u8]>,
        prefix: &str,
    ) -> Result<Vec<Vec<u8>>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        let mut out = Vec::new();
        for item in t.range(prefix..)? {
            let (k, v) = item?;
            if !k.value().starts_with(prefix) {
                break;
            }
            out.push(v.value().to_vec());
        }
        Ok(out)
    }

    /// All keys stored under `prefix` in an index table.
    fn index_keys_with_prefix(
        &self,
        table: TableDefinition<&str, &[u8]>,
        prefix: &str,
    ) -> Result<Vec<String>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        let mut out = Vec::new();
        for item in t.range(prefix..)? {
            let (k, _) = item?;
            let key = k.value().to_string();
            if !key.starts_with(prefix) {
                break;
            }
            out.push(key);
        }
        Ok(out)
    }

    /// Fetch messages by id in one read transaction under one
    /// key lock, in the order the ids were given, skipping ids
    /// with no record. The index-driven list/search paths used
    /// to call `get_message` per id — a fresh read transaction
    /// and key lock per message on every history page and every
    /// search.
    pub(crate) fn get_messages_by_ids(&self, ids: &[String]) -> Result<Vec<MessageRecord>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self.lock_key();
        let txn = self.db.begin_read()?;
        let t = txn.open_table(MESSAGES)?;
        let mut messages = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(ciphertext) = t.get(id.as_str())? else {
                continue;
            };
            let mut aad = MESSAGES.name().as_bytes().to_vec();
            aad.push(b':');
            aad.extend_from_slice(id.as_bytes());
            let json = Zeroizing::new(decrypt(&guard, ciphertext.value(), &aad)?);
            messages.push(serde_json::from_slice(&json)?);
        }
        Ok(messages)
    }

    /// `(message_id, conversation_id)` pairs whose body contains
    /// every word in `words`, from the word index alone — no
    /// message record is decrypted.
    fn matching_word_index_entries(&self, words: &[String]) -> Result<Vec<(String, String)>> {
        let hashes: Vec<String> = {
            let guard = self.lock_key();
            let subkey = word_index_subkey(&guard);
            words.iter().map(|word| word_hash(word, &subkey)).collect()
        };
        self.matching_index_entries(WORD_INDEX, &hashes)
    }

    /// `(message_id, conversation_id)` pairs present under
    /// *every* hash in `hashes` in `table` (intersection),
    /// read in one transaction. No message record is
    /// decrypted.
    fn matching_index_entries(
        &self,
        table: TableDefinition<&str, &[u8]>,
        hashes: &[String],
    ) -> Result<Vec<(String, String)>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        // Dedupe (a repeated word/trigram must not probe
        // itself), then count posting lists without
        // allocating their values and intersect from the
        // smallest: intersecting in query order built a
        // hash set of the *first* term's postings — a common
        // word ("the", "আমি") made every multi-word search
        // allocate and hash its whole posting list before
        // the rare term could cut it down. Counting still
        // scans each list's keys, but probing the other
        // lists per surviving candidate is a point lookup,
        // and no large set is ever built.
        let mut unique: Vec<&String> = Vec::with_capacity(hashes.len());
        for hash in hashes {
            if !unique.contains(&hash) {
                unique.push(hash);
            }
        }
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        let mut smallest: Option<(&String, usize)> = None;
        for hash in &unique {
            let prefix = format!("{hash}:");
            let mut count = 0usize;
            for item in t.range(prefix.as_str()..)? {
                let (k, _) = item?;
                if !k.value().starts_with(&prefix) {
                    break;
                }
                count += 1;
            }
            if count == 0 {
                return Ok(Vec::new());
            }
            if smallest.is_none_or(|(_, best)| count < best) {
                smallest = Some((hash, count));
            }
        }
        let (base_hash, base_count) = smallest.expect("non-empty hashes");
        let prefix = format!("{base_hash}:");
        let mut out: Vec<(String, String)> = Vec::with_capacity(base_count);
        for item in t.range(prefix.as_str()..)? {
            let (k, v) = item?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let entry = parse_word_index_value(v.value());
            let mut present_everywhere = true;
            for hash in &unique {
                if *hash == base_hash {
                    continue;
                }
                let probe = format!("{hash}:{}", entry.0);
                match t.get(probe.as_str())? {
                    Some(value) if parse_word_index_value(value.value()) == entry => {}
                    _ => {
                        present_everywhere = false;
                        break;
                    }
                }
            }
            if present_everywhere {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Distinct values present under *any* hash in
    /// `hashes` in `table`, read in one transaction — the
    /// union lookup (a term's deletion variants nominate
    /// words jointly, and those words nominate messages
    /// jointly, unlike the intersection above). No message
    /// record is decrypted.
    fn union_index_values(
        &self,
        table: TableDefinition<&str, &[u8]>,
        hashes: &[String],
    ) -> Result<Vec<Vec<u8>>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        let mut values: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        for hash in hashes {
            let prefix = format!("{hash}:");
            for item in t.range(prefix.as_str()..)? {
                let (k, v) = item?;
                if !k.value().starts_with(&prefix) {
                    break;
                }
                values.insert(v.value().to_vec());
            }
        }
        Ok(values.into_iter().collect())
    }

    /// Denominator for smart-search rarity: every message
    /// passing the filters (only the conversation filter
    /// can be present on the indexed path).
    fn smart_search_document_count(&self, conversation: Option<&str>) -> Result<usize> {
        if let Some(conversation_id) = conversation {
            let prefix = format!("{conversation_id}:");
            let txn = self.db.begin_read()?;
            let t = txn.open_table(MSG_BY_CONV)?;
            let mut count = 0usize;
            for item in t.range(prefix.as_str()..)? {
                let (k, _) = item?;
                if !k.value().starts_with(&prefix) {
                    break;
                }
                count += 1;
            }
            Ok(count)
        } else {
            // Table metadata, not a scan: counting by
            // iteration walked every message key on
            // every smart search.
            let txn = self.db.begin_read()?;
            let t = txn.open_table(MESSAGES)?;
            Ok(usize::try_from(t.len()?).unwrap_or(usize::MAX))
        }
    }

    /// Candidate message ids and rarity weights for a smart
    /// search, from the word/trigram/typo indexes alone —
    /// no message record is decrypted. The caller
    /// (`Store::smart_search_messages`) has already decided
    /// the query is indexable: no sender/kind/date filters
    /// and no term too long for the typo index.
    ///
    /// Nomination is a superset of everything ranking can
    /// match, by match kind:
    ///
    /// - exact token: the term's word-index posting list;
    /// - prefix/substring (term of 3+ chars): the body
    ///   contains the term contiguously, so it contains
    ///   every trigram of the term — trigram intersection;
    /// - typo (term of 5+ chars): a token within the edit
    ///   budget shares a deletion variant with the term —
    ///   typo-index union over the term's variants names
    ///   the candidate words, whose postings nominate;
    /// - phrase: the longest phrase token's word posting
    ///   list (a phrase match holds that token exactly).
    ///
    /// Rarity weights are computed over the whole filtered
    /// universe, not the candidates: document frequency is
    /// the term's exact posting count (one entry per
    /// message holding the token), the denominator is the
    /// message count (or the conversation's index count),
    /// so indexed scores equal scan scores exactly.
    ///
    /// Returns `None` when a legacy word-index value (bare
    /// message id, no conversation) makes the conversation
    /// filter unanswerable from the index; the caller then
    /// scans. The open-time v2 rebuild rewrites those
    /// values, so this is a belt-and-braces path.
    pub(crate) fn smart_search_index_candidates(
        &self,
        parsed: &crate::smart_search::ParsedQuery,
        conversation: Option<&str>,
    ) -> Result<Option<SmartSearchCandidates>> {
        let subkeys = {
            let guard = self.lock_key();
            IndexSubkeys::derive(&guard)
        };
        let document_count = self.smart_search_document_count(conversation)?;
        let mut candidate_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Nominate entries, applying the conversation
        // filter from the index value. `false` return means
        // a legacy value blocked the filter: fall back.
        let nominate = |entries: Vec<(String, String)>,
                        candidate_ids: &mut std::collections::HashSet<String>|
         -> bool {
            for (id, entry_conversation) in entries {
                match conversation {
                    Some(_) if entry_conversation.is_empty() => return false,
                    Some(wanted) if entry_conversation != wanted => {}
                    _ => {
                        candidate_ids.insert(id);
                    }
                }
            }
            true
        };
        let mut rarity = std::collections::HashMap::new();
        for term in &parsed.terms {
            let exact = self.matching_word_index_entries(std::slice::from_ref(term))?;
            let document_frequency = match conversation {
                Some(wanted) => {
                    if exact.iter().any(|(_, entry)| entry.is_empty()) {
                        return Ok(None);
                    }
                    exact.iter().filter(|(_, entry)| entry == wanted).count()
                }
                None => exact.len(),
            };
            rarity.insert(
                term.clone(),
                crate::smart_search::rarity_weight(document_frequency, document_count),
            );
            if !nominate(exact, &mut candidate_ids) {
                return Ok(None);
            }
            let term_chars = term.chars().count();
            if term_chars >= 3 {
                // Exact/prefix/substring: body contains the
                // term, hence all its trigrams.
                let hashes = trigram_hashes(term, &subkeys.trigram);
                let entries = self.matching_index_entries(TRIGRAM_INDEX, &hashes)?;
                if !nominate(entries, &mut candidate_ids) {
                    return Ok(None);
                }
            }
            if crate::smart_search::typo_max_edits(term_chars) > 0 {
                let hashes: Vec<String> = crate::smart_search::typo_query_variants(term)
                    .iter()
                    .map(|variant| {
                        aether_crypto::hash::blake3_keyed_hex(&subkeys.typo, variant.as_bytes())
                    })
                    .collect();
                // Variants name candidate words; the words'
                // postings nominate the messages.
                let word_hashes: Vec<String> = self
                    .union_index_values(TYPO_INDEX, &hashes)?
                    .iter()
                    .map(|value| String::from_utf8_lossy(value).into_owned())
                    .collect();
                let entries: Vec<(String, String)> = self
                    .union_index_values(WORD_INDEX, &word_hashes)?
                    .iter()
                    .map(|value| parse_word_index_value(value))
                    .collect();
                if !nominate(entries, &mut candidate_ids) {
                    return Ok(None);
                }
            }
        }
        for phrase in &parsed.phrases {
            // A phrase match holds every phrase token
            // exactly; nominate from the longest token's
            // posting list, the likeliest to be smallest.
            let Some(token) = phrase.iter().max_by_key(|token| token.chars().count()) else {
                continue;
            };
            let entries = self.matching_word_index_entries(std::slice::from_ref(token))?;
            if !nominate(entries, &mut candidate_ids) {
                return Ok(None);
            }
        }
        let mut candidate_ids: Vec<String> = candidate_ids.into_iter().collect();
        candidate_ids.sort();
        Ok(Some((candidate_ids, rarity)))
    }

    fn insert_message_indexes(
        txn: &WriteTransaction,
        message: &MessageRecord,
        subkeys: &IndexSubkeys,
    ) -> Result<()> {
        // Each index table is opened once for the whole message:
        // opening per word made storing a long message reopen
        // `word_index` once per distinct word.
        {
            let mut t = txn.open_table(MSG_BY_CONV)?;
            t.insert(conv_index_key(message).as_str(), message.id.as_bytes())?;
        }
        {
            let value = word_index_value(message);
            {
                let mut t = txn.open_table(WORD_INDEX)?;
                for key in word_index_keys(message, &subkeys.word) {
                    t.insert(key.as_str(), value.as_bytes())?;
                }
            }
            {
                let mut t = txn.open_table(TRIGRAM_INDEX)?;
                for key in trigram_index_keys(message, &subkeys.trigram) {
                    t.insert(key.as_str(), value.as_bytes())?;
                }
            }
            {
                let mut t = txn.open_table(TYPO_INDEX)?;
                for (key, word_hash) in typo_index_entries(message, subkeys) {
                    t.insert(key.as_str(), word_hash.as_bytes())?;
                }
            }
        }
        if let Some(media_id) = &message.media_id {
            let mut t = txn.open_table(MEDIA_BY_CONV)?;
            // Per-message key: two messages in one conversation
            // can reference the same media id (forward/resend);
            // a conv:media key made deleting one message drop
            // the other's gallery entry.
            let media_key = format!("{}:{media_id}:{}", message.conversation_id, message.id);
            t.insert(media_key.as_str(), media_id.as_bytes())?;
        }
        Ok(())
    }

    fn remove_message_indexes(
        txn: &WriteTransaction,
        message: &MessageRecord,
        subkeys: &IndexSubkeys,
    ) -> Result<()> {
        {
            let mut t = txn.open_table(MSG_BY_CONV)?;
            t.remove(conv_index_key(message).as_str())?;
        }
        {
            let mut t = txn.open_table(WORD_INDEX)?;
            for key in word_index_keys(message, &subkeys.word) {
                t.remove(key.as_str())?;
            }
        }
        {
            let mut t = txn.open_table(TRIGRAM_INDEX)?;
            for key in trigram_index_keys(message, &subkeys.trigram) {
                t.remove(key.as_str())?;
            }
        }
        {
            // Typo entries are vocabulary-level, shared by
            // every message holding the token: drop a
            // token's variants only when this removal took
            // its last word-index posting, so other
            // messages keep their typo nomination and
            // deleted vocabulary does not linger as hashes.
            // The posting check is a range seek plus one
            // item per distinct token.
            let word_index = txn.open_table(WORD_INDEX)?;
            let mut typo = txn.open_table(TYPO_INDEX)?;
            for token in tokenize(&message.body) {
                let word_hash = word_hash(&token, &subkeys.word);
                let prefix = format!("{word_hash}:");
                let still_posted = match word_index.range(prefix.as_str()..)?.next() {
                    Some(item) => item?.0.value().starts_with(&prefix),
                    None => false,
                };
                if !still_posted {
                    for (key, _) in typo_token_entries(&token, subkeys) {
                        typo.remove(key.as_str())?;
                    }
                }
            }
        }
        if let Some(media_id) = &message.media_id {
            let mut t = txn.open_table(MEDIA_BY_CONV)?;
            let media_key = format!("{}:{media_id}:{}", message.conversation_id, message.id);
            t.remove(media_key.as_str())?;
            // Legacy conv:media entry from before per-message keys.
            let legacy_key = format!("{}:{media_id}", message.conversation_id);
            t.remove(legacy_key.as_str())?;
        }
        Ok(())
    }

    /// Store a contact.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_contact(&self, contact: &ContactRecord) -> Result<()> {
        self.put(CONTACTS, &contact.peer_id, contact)?;
        self.bump_contacts_generation();
        Ok(())
    }

    /// Monotonic counter of contact-table mutations through
    /// this store instance: every successful
    /// [`Store::put_contact`], [`Store::delete_contact`],
    /// [`Store::import_all_tables`] and
    /// [`Store::import_backup_rows`] bumps it. UI caches
    /// keyed on contact facts (verified counts, display
    /// names) capture it before reading contacts and only
    /// reuse an entry while it is unchanged, so a
    /// verified-flag flip, rename, delete or restore can
    /// never leave stale facts on screen. It is
    /// process-local by design: the app holds one store,
    /// and a fresh process starts with empty caches anyway.
    #[must_use]
    pub fn contacts_generation(&self) -> u64 {
        self.contacts_generation.load(Ordering::Acquire)
    }

    fn bump_contacts_generation(&self) {
        self.contacts_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Process-unique id of this open store instance.
    /// In-memory caches of store blobs key on
    /// `(instance_id, generation)`: generations restart at
    /// zero on reopen, so the instance id is what stops a
    /// reopened store at the same path (logout, restore,
    /// tests) from serving the previous instance's cache.
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Monotonic counter of app-state mutations through
    /// this store instance: every successful
    /// [`Store::put_app_state`],
    /// [`Store::put_app_state_batch`] (once per batch, not
    /// per blob), [`Store::import_all_tables`] and
    /// [`Store::import_backup_rows`] bumps it. A cache of
    /// one app-state blob (the accept-resend schedule)
    /// captures it before reading and only reuses its entry
    /// while it is unchanged, so any other writer — a
    /// direct put of the same key, a restore — invalidates
    /// it instead of being overwritten by a stale copy.
    /// Process-local by design, like
    /// [`Store::contacts_generation`].
    #[must_use]
    pub fn app_state_generation(&self) -> u64 {
        self.app_state_generation.load(Ordering::Acquire)
    }

    fn bump_app_state_generation(&self) {
        self.app_state_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Get a contact by peer id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_contact(&self, peer_id: &str) -> Result<Option<ContactRecord>> {
        self.get(CONTACTS, peer_id)
    }

    /// List all contacts.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        self.list(CONTACTS)
    }

    /// Delete a contact by peer id. Messages and conversations are
    /// left in the store (the UI deletes the direct conversation
    /// separately when the user deletes a contact).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_contact(&self, peer_id: &str) -> Result<()> {
        self.remove(CONTACTS, peer_id)?;
        self.bump_contacts_generation();
        Ok(())
    }

    /// Delete one value from a table.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn remove(&self, table: TableDefinition<&str, &[u8]>, key: &str) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(table)?;
            t.remove(key)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Store a conversation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_conversation(&self, conversation: &ConversationRecord) -> Result<()> {
        self.put(CONVERSATIONS, &conversation.id, conversation)
    }

    /// The conversation with `id`, if any. Decrypts that one
    /// record only — a group/channel record carries its whole
    /// roster, so finding one conversation through
    /// [`Store::list_conversations`] decrypts every roster in
    /// the store on every lookup (header refresh, pin state,
    /// disappearing timer, touch-on-send, …).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_conversation(&self, id: &str) -> Result<Option<ConversationRecord>> {
        self.get(CONVERSATIONS, id)
    }

    /// List all conversations.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_conversations(&self) -> Result<Vec<ConversationRecord>> {
        self.list(CONVERSATIONS)
    }

    /// Delete a conversation record by id. Its messages stay in the
    /// store (orphaned but harmless) so deleting a chat never
    /// destroys message history that a backup could still restore.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_conversation(&self, conversation_id: &str) -> Result<()> {
        self.remove(CONVERSATIONS, conversation_id)
    }

    /// Store (or update) a group / channel record, keyed by its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_group_record(&self, group: &GroupRecord) -> Result<()> {
        self.put(GROUPS, &group.id, group)
    }

    /// The group / channel record with `id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_group_record(&self, id: &str) -> Result<Option<GroupRecord>> {
        self.get(GROUPS, id)
    }

    /// All group / channel records, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_group_records(&self) -> Result<Vec<GroupRecord>> {
        let mut groups: Vec<GroupRecord> = self.list(GROUPS)?;
        groups.sort_by_key(|record| (record.created_millis, record.id.clone()));
        Ok(groups)
    }

    /// Delete a group / channel record by id. Its conversation
    /// record (if any) is left alone — the UI deletes that
    /// separately when the user leaves or deletes the group.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_group_record(&self, id: &str) -> Result<()> {
        self.remove(GROUPS, id)
    }

    /// Store a message, maintaining the conversation, word and media
    /// indexes. Re-storing an existing message replaces its index
    /// entries (old words / media links are removed).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_message(&self, message: &MessageRecord) -> Result<()> {
        // Hold the key for the whole read-encrypt-write: the old
        // message is looked up with the same key the new ciphertext
        // is written with, so a concurrent `rekey` cannot slip
        // between the two.
        let guard = self.lock_key();
        let json = Zeroizing::new(serde_json::to_vec(message)?);
        let mut aad = MESSAGES.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(message.id.as_bytes());
        let ciphertext = encrypt(&guard, &json, &aad)?;
        let subkeys = IndexSubkeys::derive(&guard);
        let txn = self.db.begin_write()?;
        {
            // Read the old record inside the write
            // transaction: reading it beforehand raced a
            // concurrent put/delete of the same id and
            // could remove the wrong index entries or
            // resurrect a deleted message.
            let old = Self::existing_record::<MessageRecord>(&txn, MESSAGES, &message.id, &guard)?;
            if let Some(old) = &old {
                Self::remove_message_indexes(&txn, old, &subkeys)?;
            }
            {
                let mut t = txn.open_table(MESSAGES)?;
                t.insert(message.id.as_str(), ciphertext.as_slice())?;
            }
            Self::insert_message_indexes(&txn, message, &subkeys)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Get a message by id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_message(&self, id: &str) -> Result<Option<MessageRecord>> {
        self.get(MESSAGES, id)
    }

    /// Delete a message by id, removing its search-word, trigram,
    /// typo and media
    /// index entries in the same write transaction. Returns `true`
    /// when a message was deleted, `false` when there was nothing
    /// with that id. Used by the disappearing-message sweep (and
    /// delete-for-everyone): the message itself is gone, and the
    /// search index can no longer find it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_message(&self, id: &str) -> Result<bool> {
        let guard = self.lock_key();
        let subkeys = IndexSubkeys::derive(&guard);
        let txn = self.db.begin_write()?;
        {
            let old = Self::existing_record::<MessageRecord>(&txn, MESSAGES, id, &guard)?;
            let Some(old) = old else {
                return Ok(false);
            };
            Self::remove_message_indexes(&txn, &old, &subkeys)?;
            let mut t = txn.open_table(MESSAGES)?;
            t.remove(id)?;
        }
        txn.commit()?;
        Ok(true)
    }

    /// List all messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_messages(&self) -> Result<Vec<MessageRecord>> {
        self.list(MESSAGES)
    }

    /// Search messages whose body contains `query` as a substring
    /// (case-insensitive), with pagination (`offset` messages
    /// skipped, at most `limit` returned), in send order.
    ///
    /// This is a substring search, not the word search of
    /// [`Store::search_messages`]: a query such as `"eceipt"` or
    /// `"HELLO"` matches `"Hello receipt"` even though it is not a
    /// whole word. A needle of 3+ characters is answered from
    /// the keyed trigram index: the posting lists of the
    /// needle's trigrams are intersected and only the
    /// candidate records are decrypted, then each candidate
    /// is verified with the exact substring predicate (the
    /// index can over-approximate — a body holding every
    /// trigram of the needle in different places — but never
    /// under-approximate, since a matching body contains
    /// every needle trigram). A 1–2 character needle has no
    /// trigram, so it falls back to the streaming scan: one
    /// record at a time under one read transaction, keeping
    /// only matches, peak memory the match set. Either way
    /// the results are identical, sorted by send time, then
    /// paged. An empty query matches nothing; a page past
    /// the end is empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn search_messages_paged(
        &self,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<MessageRecord>> {
        let needle = crate::smart_search::normalize_search_text(&query.trim().to_lowercase());
        if needle.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        if needle.chars().count() >= 3 {
            let hashes = {
                let guard = self.lock_key();
                trigram_hashes(&needle, &trigram_index_subkey(&guard))
            };
            let ids: Vec<String> = self
                .matching_index_entries(TRIGRAM_INDEX, &hashes)?
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            let mut messages: Vec<MessageRecord> = self
                .get_messages_by_ids(&ids)?
                .into_iter()
                .filter(|message| body_contains_needle(&message.body, &needle))
                .collect();
            messages.sort_by(|a, b| {
                a.sent_millis
                    .cmp(&b.sent_millis)
                    .then_with(|| a.id.cmp(&b.id))
            });
            return Ok(messages.into_iter().skip(offset).take(limit).collect());
        }
        let guard = self.lock_key();
        let txn = self.db.begin_read()?;
        let t = txn.open_table(MESSAGES)?;
        let mut messages: Vec<MessageRecord> = Vec::new();
        for item in t.iter()? {
            let (k, ciphertext) = item?;
            let mut aad = MESSAGES.name().as_bytes().to_vec();
            aad.push(b':');
            aad.extend_from_slice(k.value().as_bytes());
            let json = Zeroizing::new(decrypt(&guard, ciphertext.value(), &aad)?);
            let message: MessageRecord = serde_json::from_slice(&json)?;
            if body_contains_needle(&message.body, &needle) {
                messages.push(message);
            }
        }
        messages.sort_by(|a, b| {
            a.sent_millis
                .cmp(&b.sent_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(messages.into_iter().skip(offset).take(limit).collect())
    }

    /// List messages for one conversation, in send order, via the
    /// `msg_by_conv` index (no scan of the messages table).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_messages_for(&self, conversation_id: &str) -> Result<Vec<MessageRecord>> {
        let prefix = format!("{conversation_id}:");
        // Index keys are `conversation:timestamp:id`, so range
        // order already is send order — no re-sort, and the
        // records are fetched in one transaction.
        let ids: Vec<String> = self
            .index_values_with_prefix(MSG_BY_CONV, &prefix)?
            .iter()
            .map(|id| String::from_utf8_lossy(id).into_owned())
            .collect();
        self.get_messages_by_ids(&ids)
    }

    /// The newest message in one conversation, if any.
    ///
    /// The chat list needs only the last message per conversation;
    /// this reads the final `msg_by_conv` index entry (keys sort by
    /// zero-padded send time) and decrypts that one record, instead
    /// of decrypting the whole history to take its tail.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn last_message_for(&self, conversation_id: &str) -> Result<Option<MessageRecord>> {
        let prefix = format!("{conversation_id}:");
        let upper = format!("{prefix}\u{10ffff}");
        let id = {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(MSG_BY_CONV)?;
            let mut range = t.range(prefix.as_str()..upper.as_str())?;
            match range.next_back() {
                Some(item) => {
                    let (_, v) = item?;
                    String::from_utf8_lossy(v.value()).into_owned()
                }
                None => return Ok(None),
            }
        };
        self.get_message(&id)
    }

    /// One page of messages for one conversation, in send order
    /// (by `sent_millis`), via the `msg_by_conv` index: the index
    /// keys sort by timestamp, so the page is taken from the index
    /// itself and only the messages on the page are fetched —
    /// paging through a long conversation never loads the whole
    /// history. `offset` messages are skipped, at most `limit`
    /// returned; a page past the end is empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_messages_for_paged(
        &self,
        conversation_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<MessageRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let prefix = format!("{conversation_id}:");
        // Walk the index range and collect only the page's ids:
        // collecting every id of a long conversation to take a
        // page from it made paging O(history) in allocations.
        let mut ids: Vec<String> = Vec::with_capacity(limit.min(1024));
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(MSG_BY_CONV)?;
            for item in t.range(prefix.as_str()..)?.skip(offset) {
                let (k, v) = item?;
                if !k.value().starts_with(&prefix) {
                    break;
                }
                ids.push(String::from_utf8_lossy(v.value()).into_owned());
                if ids.len() == limit {
                    break;
                }
            }
        }
        self.get_messages_by_ids(&ids)
    }

    /// The newest `limit` messages of one conversation strictly
    /// before the cursor `(sent_millis, id)` (or the newest page
    /// when `before` is `None`), in send order, plus whether
    /// older messages remain. Reverse range scan on the
    /// `msg_by_conv` index: only `limit + 1` index entries are
    /// read and only the page's records decrypted, so opening a
    /// long conversation never loads its whole history. The
    /// cursor is the oldest message of the previous page, which
    /// keeps paging stable when new messages arrive at the tail.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_messages_for_before(
        &self,
        conversation_id: &str,
        before: Option<(u64, &str)>,
        limit: usize,
    ) -> Result<(Vec<MessageRecord>, bool)> {
        if limit == 0 {
            return Ok((Vec::new(), false));
        }
        let prefix = format!("{conversation_id}:");
        let upper = match before {
            Some((sent_millis, id)) => format!("{prefix}{sent_millis:020}:{id}"),
            None => format!("{prefix}\u{10ffff}"),
        };
        let mut ids: Vec<String> = Vec::with_capacity(limit + 1);
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(MSG_BY_CONV)?;
            for item in t.range(prefix.as_str()..upper.as_str())?.rev() {
                let (_, v) = item?;
                ids.push(String::from_utf8_lossy(v.value()).into_owned());
                if ids.len() > limit {
                    break;
                }
            }
        }
        let has_more = ids.len() > limit;
        ids.truncate(limit);
        ids.reverse();
        Ok((self.get_messages_by_ids(&ids)?, has_more))
    }

    /// Apply a delivery/read receipt: set the stored status of
    /// message `id` to `status`. Returns `true` when the message
    /// existed and was updated, `false` when there is no such
    /// message or `status` is not one of `"queued"`, `"sent"`,
    /// `"delivered"`, `"read"` or `"failed"` (a receipt for an
    /// unknown message, or with an unknown status, is dropped, not
    /// invented). Status changes do not regress from sent to queued
    /// or failed, or from delivered/read to an earlier state. A
    /// stale update for an existing message returns `true` without
    /// changing it. Status updates leave the indexes unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn update_message_status(&self, id: &str, status: &str) -> Result<bool> {
        fn rank(value: &str) -> u8 {
            match value {
                "sent" => 1,
                "delivered" => 2,
                "read" => 3,
                _ => 0,
            }
        }
        if !matches!(status, "queued" | "sent" | "delivered" | "read" | "failed") {
            return Ok(false);
        }
        // Read-modify-write inside one write transaction:
        // get-then-put raced concurrent edits (overwritten)
        // and deletes (resurrected). Status is not indexed,
        // so only the value row is rewritten.
        let guard = self.lock_key();
        let txn = self.db.begin_write()?;
        let Some(mut record) = Self::existing_record::<MessageRecord>(&txn, MESSAGES, id, &guard)?
        else {
            return Ok(false);
        };
        // Compare and write under the same transaction. A delayed
        // send result must not overwrite a newer delivery receipt.
        if rank(status) < rank(&record.status) {
            return Ok(true);
        }
        record.status = status.to_string();
        let json = Zeroizing::new(serde_json::to_vec(&record)?);
        let mut aad = MESSAGES.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(id.as_bytes());
        let ciphertext = encrypt(&guard, &json, &aad)?;
        {
            let mut t = txn.open_table(MESSAGES)?;
            t.insert(id, ciphertext.as_slice())?;
        }
        txn.commit()?;
        Ok(true)
    }

    /// Search messages whose body contains every word in `query`
    /// (case-insensitive, split on whitespace/punctuation), via the
    /// word index. Returns matches in send order.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn search_messages(&self, query: &str) -> Result<Vec<MessageRecord>> {
        let words = tokenize(query);
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = self
            .matching_word_index_entries(&words)?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let mut messages = self.get_messages_by_ids(&ids)?;
        messages.sort_by(|a, b| {
            a.sent_millis
                .cmp(&b.sent_millis)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(messages)
    }

    /// Conversation ids containing a message whose body has
    /// every word in `query` (same matching as
    /// [`Store::search_messages`]), answered from the word
    /// index alone: no message body is decrypted. This is the
    /// chat-list search path — it runs per keystroke and only
    /// ever needed the conversation set, yet used to decrypt
    /// every matching record to read one field off it.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn search_conversation_ids(
        &self,
        query: &str,
    ) -> Result<std::collections::HashSet<String>> {
        let words = tokenize(query);
        if words.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        let entries = self.matching_word_index_entries(&words)?;
        let mut conversations = std::collections::HashSet::new();
        let mut legacy_ids: Vec<String> = Vec::new();
        for (id, conversation) in entries {
            if conversation.is_empty() {
                // Legacy v1 index value (bare message id): the
                // open-time rebuild rewrites these, but resolve
                // from the record rather than dropping a match
                // if one ever survives.
                legacy_ids.push(id);
            } else {
                conversations.insert(conversation);
            }
        }
        for message in self.get_messages_by_ids(&legacy_ids)? {
            conversations.insert(message.conversation_id.clone());
        }
        Ok(conversations)
    }

    /// List media records referenced by messages in one conversation,
    /// via the `media_by_conv` index.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_media_for(&self, conversation_id: &str) -> Result<Vec<MediaRecord>> {
        let prefix = format!("{conversation_id}:");
        let ids = self.index_values_with_prefix(MEDIA_BY_CONV, &prefix)?;
        let mut media = Vec::with_capacity(ids.len());
        let mut seen = std::collections::HashSet::new();
        for id in ids {
            let id = String::from_utf8_lossy(&id).into_owned();
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(record) = self.get_media(&id)? {
                media.push(record);
            }
        }
        Ok(media)
    }

    /// List every media record (backup export collects the
    /// on-disk bytes for each of these).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_media(&self) -> Result<Vec<MediaRecord>> {
        self.list(MEDIA)
    }

    /// Store a media record.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_media(&self, media: &MediaRecord) -> Result<()> {
        // Value and hash index in one transaction under one
        // key guard, removing the old hash entry when a
        // re-stored record's content hash changed — a stale
        // entry would keep answering hash lookups for bytes
        // this record no longer holds.
        let guard = self.lock_key();
        let json = Zeroizing::new(serde_json::to_vec(media)?);
        let mut aad = MEDIA.name().as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(media.id.as_bytes());
        let ciphertext = encrypt(&guard, &json, &aad)?;
        let txn = self.db.begin_write()?;
        let old = Self::existing_record::<MediaRecord>(&txn, MEDIA, &media.id, &guard)?;
        {
            let mut t = txn.open_table(MEDIA)?;
            t.insert(media.id.as_str(), ciphertext.as_slice())?;
        }
        {
            let mut t = txn.open_table(MEDIA_BY_HASH)?;
            if let Some(old) = &old
                && old.blake3_hex != media.blake3_hex
            {
                let old_key = format!("{}:{}", old.blake3_hex, old.id);
                t.remove(old_key.as_str())?;
            }
            let key = format!("{}:{}", media.blake3_hex, media.id);
            t.insert(key.as_str(), media.id.as_bytes())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Get a media record by id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_media(&self, id: &str) -> Result<Option<MediaRecord>> {
        self.get(MEDIA, id)
    }

    /// Get a media record by its content hash: sticker packs
    /// identify stickers by the BLAKE3 hash of their image bytes,
    /// while media records are keyed by a fresh id, so a pack
    /// sticker received over P2P is found through its hash, not
    /// its id. Returns the first record with that hash, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_media_by_hash(&self, blake3_hex: &str) -> Result<Option<MediaRecord>> {
        // Prefix seek on `media_by_hash`, decrypting only
        // the candidate record(s) — this used to decrypt
        // every media record in the store per lookup. The
        // record's own hash is verified before answering,
        // so a crafted `blake3_hex` containing `:` cannot
        // prefix-match another record's entry.
        let prefix = format!("{blake3_hex}:");
        for id in self.index_values_with_prefix(MEDIA_BY_HASH, &prefix)? {
            let id = String::from_utf8_lossy(&id).into_owned();
            if let Some(record) = self.get_media(&id)?
                && record.blake3_hex == blake3_hex
            {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// Store a reaction (keyed by message + peer + emoji, so one peer
    /// can hold several different emoji on one message).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_reaction(&self, reaction: &ReactionRecord) -> Result<()> {
        let key = format!(
            "{}:{}:{}",
            reaction.message_id, reaction.peer_id, reaction.emoji
        );
        self.put(REACTIONS, &key, reaction)
    }

    /// All reactions on one message, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_reactions_for(&self, message_id: &str) -> Result<Vec<ReactionRecord>> {
        let prefix = format!("{message_id}:");
        let keys = self.index_keys_with_prefix(REACTIONS, &prefix)?;
        let mut reactions: Vec<ReactionRecord> = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(reaction) = self.get::<ReactionRecord>(REACTIONS, &key)? {
                reactions.push(reaction);
            }
        }
        reactions.sort_by_key(|r| r.created_millis);
        Ok(reactions)
    }

    /// Remove one peer's emoji reaction from a message.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_reaction(&self, message_id: &str, peer_id: &str, emoji: &str) -> Result<()> {
        let key = format!("{message_id}:{peer_id}:{emoji}");
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(REACTIONS)?;
            t.remove(key.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// List all reactions.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_reactions(&self) -> Result<Vec<ReactionRecord>> {
        self.list(REACTIONS)
    }

    /// Key for one pending reaction: one row per (message, peer,
    /// emoji), so a group reaction fans out to every member with
    /// an independent retry row per member — no member's row can
    /// supersede another's, however large the group. Toggling the
    /// same reaction again supersedes each member's own row (the
    /// `added` flag flips) instead of queueing a second delivery
    /// to that member.
    fn pending_reaction_key(message_id: &str, peer_id: &str, emoji: &str) -> String {
        format!("{message_id}:{peer_id}:{emoji}")
    }

    /// Pre-fan-out key: one row per (message, emoji). Rows still
    /// stored under it (written by an older build, or restored
    /// from an older backup) are re-keyed by
    /// [`Store::migrate_pending_reaction_keys`] on open; the
    /// accessors below also honour it until then, matching on the
    /// record's own `peer_id` so a legacy row is never read or
    /// removed as another member's delivery.
    fn legacy_pending_reaction_key(message_id: &str, emoji: &str) -> String {
        format!("{message_id}:{emoji}")
    }

    /// Re-key legacy pending-reaction rows (see
    /// [`Store::legacy_pending_reaction_key`]) to the per-member
    /// key, in one write transaction. Values are AEAD-bound to
    /// their key (the AAD is `table:key`), so each moved row is
    /// decrypted under the old key and re-encrypted under the
    /// new one; the record itself is unchanged. A legacy row
    /// whose per-member row already exists is dropped — the
    /// newer row supersedes it, exactly as a re-toggle would.
    /// Idempotent: rows already under the per-member key are
    /// left untouched. Runs once: the
    /// [`PENDING_REACTION_KEYS_V1_KEY`] marker is set in the
    /// same transaction as the re-keying, so later opens are
    /// one header-table read instead of a full decrypting
    /// scan of the table under a write transaction. A legacy
    /// row merged in afterwards (older backup) is still
    /// honoured by the accessors until it is superseded.
    fn migrate_pending_reaction_keys(&self) -> Result<()> {
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(STORE_HEADER)?;
            if t.get(PENDING_REACTION_KEYS_V1_KEY)?.is_some() {
                return Ok(());
            }
        }
        let guard = self.lock_key();
        // Stream the table in key batches inside the write
        // transaction, moving one row at a time: a large
        // undelivered-reaction backlog (one row per group
        // member per reaction) is never held decrypted in
        // full. A moved row inserted ahead of the cursor is
        // visited once more and recognised as already
        // per-member; behind the cursor it is simply done.
        // The marker is set in this same transaction, so a
        // crash mid-migration leaves no marker and the next
        // open simply migrates again.
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(PENDING_REACTIONS)?;
            let mut cursor: Option<String> = None;
            loop {
                let batch = next_key_batch(&t, cursor.as_deref())?;
                let Some(last) = batch.last() else {
                    break;
                };
                cursor = Some(last.clone());
                for key in &batch {
                    let ciphertext = {
                        let Some(value) = t.get(key.as_str())? else {
                            continue;
                        };
                        value.value().to_vec()
                    };
                    let json =
                        decrypt_record_json(PENDING_REACTIONS.name(), key, &ciphertext, &guard)?;
                    let record: PendingReactionRecord = serde_json::from_slice(&json)?;
                    let new_key = Self::pending_reaction_key(
                        &record.message_id,
                        &record.peer_id,
                        &record.emoji,
                    );
                    if *key == new_key {
                        continue;
                    }
                    // Only write the moved row when no per-member row
                    // already holds this delivery; either way the
                    // legacy key goes away.
                    if t.get(new_key.as_str())?.is_none() {
                        let mut aad = PENDING_REACTIONS.name().as_bytes().to_vec();
                        aad.push(b':');
                        aad.extend_from_slice(new_key.as_bytes());
                        let ciphertext = encrypt(&guard, &json, &aad)?;
                        t.insert(new_key.as_str(), ciphertext.as_slice())?;
                    }
                    t.remove(key.as_str())?;
                }
            }
        }
        {
            let mut header = txn.open_table(STORE_HEADER)?;
            header.insert(PENDING_REACTION_KEYS_V1_KEY, b"1".as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// One-time `word_index` v3 rebuild: v2 entries used a
    /// plain BLAKE3 of each word — dictionary-reversible
    /// from the database file alone, leaking the message
    /// vocabulary — and v1 entries additionally tokenised
    /// on bare `is_alphanumeric`, shredding Bengali words
    /// at their combining marks. When the v3 marker is
    /// absent, clear the word *and* typo indexes (typo
    /// values are word hashes, so they change format too)
    /// and rebuild both from the decrypted messages with
    /// keyed hashes, setting both markers and dropping the
    /// v2 marker in the same transaction — a crash
    /// mid-rebuild leaves no v3 marker, so the next open
    /// simply rebuilds again. With the marker present this
    /// is one header-table read.
    fn migrate_word_index_v3(&self) -> Result<()> {
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(STORE_HEADER)?;
            if t.get(WORD_INDEX_V3_KEY)?.is_some() {
                return Ok(());
            }
        }
        // The key guard is held for the whole rebuild so
        // the subkeys cannot be rekeyed away mid-stream;
        // messages stream one at a time (a legacy store can
        // hold years of history, and decrypting it all into
        // RAM to rebuild an index is exactly the peak this
        // avoids).
        let guard = self.lock_key();
        let subkeys = IndexSubkeys::derive(&guard);
        let txn = self.db.begin_write()?;
        {
            let mut word = txn.open_table(WORD_INDEX)?;
            word.retain(|_, _| false)?;
            let mut typo = txn.open_table(TYPO_INDEX)?;
            typo.retain(|_, _| false)?;
            Self::for_each_record_in_txn::<MessageRecord>(&txn, MESSAGES, &guard, |message| {
                let value = word_index_value(message);
                for key in word_index_keys(message, &subkeys.word) {
                    word.insert(key.as_str(), value.as_bytes())?;
                }
                for (key, word_hash) in typo_index_entries(message, &subkeys) {
                    typo.insert(key.as_str(), word_hash.as_bytes())?;
                }
                Ok(())
            })?;
        }
        {
            let mut t = txn.open_table(STORE_HEADER)?;
            t.insert(WORD_INDEX_V3_KEY, b"1".as_slice())?;
            t.insert(TYPO_INDEX_V1_KEY, b"1".as_slice())?;
            t.remove(WORD_INDEX_V2_KEY)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// One-time `media_by_hash` build: stores written
    /// before the index existed have no marker, so
    /// hash lookup would find nothing through it. Build
    /// it from the decrypted media records and set the
    /// marker in the same transaction. With the marker
    /// present this is one header-table read; records
    /// stored afterwards maintain it in `put_media`.
    fn migrate_media_by_hash_v1(&self) -> Result<()> {
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(STORE_HEADER)?;
            if t.get(MEDIA_BY_HASH_V1_KEY)?.is_some() {
                return Ok(());
            }
        }
        let guard = self.lock_key();
        let txn = self.db.begin_write()?;
        {
            let mut index = txn.open_table(MEDIA_BY_HASH)?;
            index.retain(|_, _| false)?;
            Self::for_each_record_in_txn::<MediaRecord>(&txn, MEDIA, &guard, |record| {
                let key = format!("{}:{}", record.blake3_hex, record.id);
                index.insert(key.as_str(), record.id.as_bytes())?;
                Ok(())
            })?;
        }
        {
            let mut t = txn.open_table(STORE_HEADER)?;
            t.insert(MEDIA_BY_HASH_V1_KEY, b"1".as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// One-time `trigram_index` build: stores written before
    /// the index existed have no marker (and an empty table,
    /// created by `init_tables`), so substring search would
    /// find nothing through it. When the marker is absent,
    /// clear the table and build it from the decrypted
    /// messages under the current store key's subkey, setting
    /// the marker in the same transaction — a crash
    /// mid-build leaves no marker, so the next open simply
    /// builds again. With the marker present this is one
    /// header-table read. Messages stored after this build
    /// maintain the index incrementally
    /// (`insert_message_indexes` / `remove_message_indexes`).
    fn migrate_trigram_index_v1(&self) -> Result<()> {
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(STORE_HEADER)?;
            if t.get(TRIGRAM_INDEX_V1_KEY)?.is_some() {
                return Ok(());
            }
        }
        let guard = self.lock_key();
        let trigram_subkey = trigram_index_subkey(&guard);
        let txn = self.db.begin_write()?;
        {
            let mut index = txn.open_table(TRIGRAM_INDEX)?;
            index.retain(|_, _| false)?;
            Self::for_each_record_in_txn::<MessageRecord>(&txn, MESSAGES, &guard, |message| {
                let value = word_index_value(message);
                for key in trigram_index_keys(message, &trigram_subkey) {
                    index.insert(key.as_str(), value.as_bytes())?;
                }
                Ok(())
            })?;
        }
        {
            let mut t = txn.open_table(STORE_HEADER)?;
            t.insert(TRIGRAM_INDEX_V1_KEY, b"1".as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// One-time `typo_index` build: stores written before
    /// the index existed have no marker (and an empty table,
    /// created by `init_tables`), so typo nomination would
    /// find nothing through it. When the marker is absent,
    /// clear the table and build it from the decrypted
    /// messages under the current store key's subkey,
    /// setting the marker in the same transaction — a crash
    /// mid-build leaves no marker, so the next open simply
    /// builds again. With the marker present this is one
    /// header-table read. Messages stored after this build
    /// maintain the index incrementally
    /// (`insert_message_indexes` / `remove_message_indexes`).
    fn migrate_typo_index_v1(&self) -> Result<()> {
        {
            let txn = self.db.begin_read()?;
            let t = txn.open_table(STORE_HEADER)?;
            if t.get(TYPO_INDEX_V1_KEY)?.is_some() {
                return Ok(());
            }
        }
        let guard = self.lock_key();
        let subkeys = IndexSubkeys::derive(&guard);
        let txn = self.db.begin_write()?;
        {
            let mut index = txn.open_table(TYPO_INDEX)?;
            index.retain(|_, _| false)?;
            Self::for_each_record_in_txn::<MessageRecord>(&txn, MESSAGES, &guard, |message| {
                for (key, word_hash) in typo_index_entries(message, &subkeys) {
                    index.insert(key.as_str(), word_hash.as_bytes())?;
                }
                Ok(())
            })?;
        }
        {
            let mut t = txn.open_table(STORE_HEADER)?;
            t.insert(TYPO_INDEX_V1_KEY, b"1".as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Store (or supersede) one member's pending reaction
    /// delivery. A legacy row for the same member is removed, so
    /// the delivery lives under exactly one key.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_pending_reaction(&self, pending: &PendingReactionRecord) -> Result<()> {
        let key = Self::pending_reaction_key(&pending.message_id, &pending.peer_id, &pending.emoji);
        self.put(PENDING_REACTIONS, &key, pending)?;
        let legacy_key = Self::legacy_pending_reaction_key(&pending.message_id, &pending.emoji);
        if let Some(legacy) = self.get::<PendingReactionRecord>(PENDING_REACTIONS, &legacy_key)?
            && legacy.peer_id == pending.peer_id
        {
            self.remove_key(PENDING_REACTIONS, &legacy_key)?;
        }
        Ok(())
    }

    /// The pending reaction delivery for one (message, peer,
    /// emoji), if any. Falls back to a not-yet-migrated legacy
    /// row only when that row belongs to this peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_pending_reaction(
        &self,
        message_id: &str,
        peer_id: &str,
        emoji: &str,
    ) -> Result<Option<PendingReactionRecord>> {
        let key = Self::pending_reaction_key(message_id, peer_id, emoji);
        if let Some(record) = self.get(PENDING_REACTIONS, &key)? {
            return Ok(Some(record));
        }
        let legacy_key = Self::legacy_pending_reaction_key(message_id, emoji);
        Ok(self
            .get::<PendingReactionRecord>(PENDING_REACTIONS, &legacy_key)?
            .filter(|record| record.peer_id == peer_id))
    }

    /// All pending reaction deliveries, oldest first — one row
    /// per (message, peer, emoji), so every group member's
    /// undelivered copy is listed. A legacy row shadowed by its
    /// per-member row (migration not yet run) is listed once,
    /// as the per-member row.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_pending_reactions(&self) -> Result<Vec<PendingReactionRecord>> {
        let guard = self.lock_key();
        let entries = self.list_raw(PENDING_REACTIONS, &guard)?;
        let mut by_delivery: BTreeMap<(String, String, String), (bool, PendingReactionRecord)> =
            BTreeMap::new();
        for (key, json) in entries {
            let record: PendingReactionRecord = serde_json::from_slice(&json)?;
            let is_current_key = key
                == Self::pending_reaction_key(&record.message_id, &record.peer_id, &record.emoji);
            let delivery = (
                record.message_id.clone(),
                record.peer_id.clone(),
                record.emoji.clone(),
            );
            match by_delivery.get(&delivery) {
                Some((existing_is_current, _)) if *existing_is_current && !is_current_key => {}
                _ => {
                    by_delivery.insert(delivery, (is_current_key, record));
                }
            }
        }
        let mut pending: Vec<PendingReactionRecord> = by_delivery
            .into_values()
            .map(|(_, record)| record)
            .collect();
        pending.sort_by_key(|record| record.created_millis);
        Ok(pending)
    }

    /// Which of `message_ids` have a pending reaction delivery
    /// with at least one failed attempt — the message list's
    /// "reaction not delivered" marker. Prefix-scans the
    /// pending table per displayed message (keys are
    /// `message:peer:emoji`, legacy `message:emoji` included)
    /// and decrypts only those rows: listing every pending
    /// row per history refresh decrypts one row per group
    /// member per undelivered reaction, however large the
    /// roster, to mark a single page of messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn undelivered_reaction_message_ids<'a>(
        &self,
        message_ids: impl IntoIterator<Item = &'a str>,
    ) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for message_id in message_ids {
            if out.iter().any(|id| id == message_id) {
                continue;
            }
            let prefix = format!("{message_id}:");
            for key in self.index_keys_with_prefix(PENDING_REACTIONS, &prefix)? {
                if let Some(record) = self.get::<PendingReactionRecord>(PENDING_REACTIONS, &key)?
                    && record.message_id == message_id
                    && record.attempts >= 1
                {
                    out.push(message_id.to_string());
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Remove one key from a value table.
    fn remove_key(&self, table: TableDefinition<&str, &[u8]>, key: &str) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(table)?;
            t.remove(key)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Remove one member's pending reaction delivery (delivered,
    /// or superseded by a newer toggle of the same reaction).
    /// Other members' rows for the same message and emoji are
    /// untouched. A legacy row is removed only when it belongs
    /// to this peer.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_pending_reaction(
        &self,
        message_id: &str,
        peer_id: &str,
        emoji: &str,
    ) -> Result<()> {
        let key = Self::pending_reaction_key(message_id, peer_id, emoji);
        self.remove_key(PENDING_REACTIONS, &key)?;
        let legacy_key = Self::legacy_pending_reaction_key(message_id, emoji);
        if let Some(legacy) = self.get::<PendingReactionRecord>(PENDING_REACTIONS, &legacy_key)?
            && legacy.peer_id == peer_id
        {
            self.remove_key(PENDING_REACTIONS, &legacy_key)?;
        }
        Ok(())
    }

    /// Remove one member's pending reaction delivery only when
    /// it still carries the `added` state that was just sent.
    /// Returns whether a row was removed. A toggle that landed
    /// while the send was in flight flips the row; removing it
    /// then would silently drop the newer state, so the flipped
    /// row stays queued for its own delivery.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_pending_reaction_if_matches(
        &self,
        message_id: &str,
        peer_id: &str,
        emoji: &str,
        added: bool,
    ) -> Result<bool> {
        match self.get_pending_reaction(message_id, peer_id, emoji)? {
            Some(record) if record.added == added => {
                self.remove_pending_reaction(message_id, peer_id, emoji)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Key for one pending group delivery: one row per (group,
    /// message, member).
    fn pending_group_delivery_key(group_id: &str, message_id: &str, member_id: &str) -> String {
        format!("{group_id}:{message_id}:{member_id}")
    }

    /// Store a pending per-member copy of a group text message.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_pending_group_delivery(&self, pending: &PendingGroupDeliveryRecord) -> Result<()> {
        let key = Self::pending_group_delivery_key(
            &pending.group_id,
            &pending.message_id,
            &pending.member_id,
        );
        self.put(PENDING_GROUP_DELIVERIES, &key, pending)
    }

    /// All pending per-member group deliveries, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_pending_group_deliveries(&self) -> Result<Vec<PendingGroupDeliveryRecord>> {
        let mut pending: Vec<PendingGroupDeliveryRecord> = self.list(PENDING_GROUP_DELIVERIES)?;
        pending.sort_by_key(|record| record.created_millis);
        Ok(pending)
    }

    /// Remove a pending per-member group delivery (delivered, or
    /// no longer deliverable).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_pending_group_delivery(
        &self,
        group_id: &str,
        message_id: &str,
        member_id: &str,
    ) -> Result<()> {
        let key = Self::pending_group_delivery_key(group_id, message_id, member_id);
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(PENDING_GROUP_DELIVERIES)?;
            t.remove(key.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Store (or update) a scheduled message, keyed by its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_scheduled_message(&self, scheduled: &ScheduledMessageRecord) -> Result<()> {
        self.put(SCHEDULED_MESSAGES, &scheduled.id, scheduled)
    }

    /// The scheduled message with `id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_scheduled_message(&self, id: &str) -> Result<Option<ScheduledMessageRecord>> {
        self.get(SCHEDULED_MESSAGES, id)
    }

    /// All scheduled messages, in send-time order.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_scheduled_messages(&self) -> Result<Vec<ScheduledMessageRecord>> {
        let mut scheduled: Vec<ScheduledMessageRecord> = self.list(SCHEDULED_MESSAGES)?;
        scheduled.sort_by_key(|record| (record.send_at_millis, record.created_millis));
        Ok(scheduled)
    }

    /// Remove a scheduled message (sent, cancelled, or discarded).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_scheduled_message(&self, id: &str) -> Result<()> {
        self.remove(SCHEDULED_MESSAGES, id)
    }

    /// Delete one media record (a cancelled scheduled send's
    /// staged copy, once nothing references it). The caller
    /// removes the local file; this only drops the record
    /// and its hash index entry.
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn delete_media(&self, id: &str) -> Result<()> {
        let guard = self.lock_key();
        let txn = self.db.begin_write()?;
        let old = Self::existing_record::<MediaRecord>(&txn, MEDIA, id, &guard)?;
        {
            let mut t = txn.open_table(MEDIA)?;
            t.remove(id)?;
        }
        if let Some(old) = &old {
            let mut t = txn.open_table(MEDIA_BY_HASH)?;
            let key = format!("{}:{}", old.blake3_hex, old.id);
            t.remove(key.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Store (or replace) the draft for one conversation. One row
    /// per conversation: saving a draft replaces the previous one.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_draft(&self, draft: &DraftRecord) -> Result<()> {
        self.put(DRAFTS, &draft.conversation_id, draft)
    }

    /// The draft for one conversation, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_draft(&self, conversation_id: &str) -> Result<Option<DraftRecord>> {
        self.get(DRAFTS, conversation_id)
    }

    /// Delete the draft for one conversation (sent, or cleared by
    /// the user). Missing drafts are a no-op.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn remove_draft(&self, conversation_id: &str) -> Result<()> {
        self.remove(DRAFTS, conversation_id)
    }

    /// Every draft row, including empty tombstones left by a
    /// cleared draft (linked-device sync needs their
    /// timestamps so an older synced copy cannot resurrect
    /// text the user already sent or erased).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_drafts(&self) -> Result<Vec<DraftRecord>> {
        self.list(DRAFTS)
    }

    /// Store (or update) an installed sticker pack, keyed by its
    /// pack id. Packs are local-first: the bundled pack is
    /// installed at startup, user-installed packs survive restarts
    /// through this table.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_sticker_pack(&self, pack: &StickerPackRecord) -> Result<()> {
        self.put(STICKER_PACKS, &pack.pack_id, pack)
    }

    /// The installed sticker pack with `pack_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_sticker_pack(&self, pack_id: &str) -> Result<Option<StickerPackRecord>> {
        self.get(STICKER_PACKS, pack_id)
    }

    /// All installed sticker packs, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_sticker_packs(&self) -> Result<Vec<StickerPackRecord>> {
        let mut packs: Vec<StickerPackRecord> = self.list(STICKER_PACKS)?;
        packs.sort_by_key(|pack| (pack.installed_millis, pack.pack_id.clone()));
        Ok(packs)
    }

    /// Delete an installed sticker pack by id. Its media records
    /// are left alone — uninstalling a pack never deletes stickers
    /// already sent or received.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_sticker_pack(&self, pack_id: &str) -> Result<()> {
        self.remove(STICKER_PACKS, pack_id)
    }

    /// Store (or update) a custom reaction emoji set, keyed by
    /// its set id. Sets are local-only data in the encrypted
    /// store; re-storing replaces the previous name / emoji list.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_emoji_set(&self, set: &EmojiSetRecord) -> Result<()> {
        self.put(EMOJI_SETS, &set.set_id, set)
    }

    /// The reaction emoji set with `set_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_emoji_set(&self, set_id: &str) -> Result<Option<EmojiSetRecord>> {
        self.get(EMOJI_SETS, set_id)
    }

    /// All reaction emoji sets, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn list_emoji_sets(&self) -> Result<Vec<EmojiSetRecord>> {
        let mut sets: Vec<EmojiSetRecord> = self.list(EMOJI_SETS)?;
        sets.sort_by_key(|set| (set.created_millis, set.set_id.clone()));
        Ok(sets)
    }

    /// Delete a reaction emoji set by id.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_emoji_set(&self, set_id: &str) -> Result<()> {
        self.remove(EMOJI_SETS, set_id)
    }

    /// Store a poll, keyed by poll id (= the poll message id).
    /// Re-storing replaces the previous state (a new ballot, or
    /// the closed flag).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_poll(&self, poll: &PollRecord) -> Result<()> {
        self.put(POLLS, &poll.poll_id, poll)
    }

    /// The poll with `poll_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn get_poll(&self, poll_id: &str) -> Result<Option<PollRecord>> {
        self.get(POLLS, poll_id)
    }

    /// Delete a poll by id. Used when its poll message is deleted
    /// for everyone, so no orphaned poll state survives.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn delete_poll(&self, poll_id: &str) -> Result<()> {
        self.remove(POLLS, poll_id)
    }

    /// Store settings (single row, key `"settings"`).
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn put_settings(&self, settings: &SettingsRecord) -> Result<()> {
        self.put(SETTINGS, "settings", settings)
    }

    /// Load settings, or the defaults if none have been saved.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn settings(&self) -> Result<SettingsRecord> {
        let mut settings: SettingsRecord = self.get(SETTINGS, "settings")?.unwrap_or_default();
        // white-default: one-time migration of the implicit
        // old dark default to white (explicit choices carry
        // `theme_chosen` and are preserved). Persisted here so
        // every consumer — startup cache, init, linked-device
        // snapshot, backup — sees the migrated value; a failed
        // write only means the migration retries next load,
        // the in-memory value is already correct.
        if settings.normalize_theme() {
            let _ = self.put_settings(&settings);
        }
        Ok(settings)
    }

    /// Store one app-layer state blob (extra settings, known-peer
    /// invites, peer identities, expected fingerprints),
    /// AEAD-encrypted under the store key. Replaces the plaintext
    /// JSON side files these used to live in (audit C5).
    ///
    /// # Errors
    ///
    /// Returns an error if the value cannot be serialised or
    /// written.
    pub fn put_app_state<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.put(APP_STATE, key, value)?;
        self.bump_app_state_generation();
        Ok(())
    }

    /// Store several app-state blobs in one write
    /// transaction / one commit. Callers that persist a
    /// set of books together (mailbox sender books, accept
    /// chain) previously paid one fsync'd commit per blob
    /// and could crash between blobs, leaving the set
    /// inconsistent; the batch is atomic. Values are
    /// `serde_json::Value` so heterogeneous book types can
    /// share one call (`serde_json::to_value(&book)?`).
    ///
    /// # Errors
    ///
    /// Returns an error if a value cannot be serialised or
    /// the batch cannot be written; nothing is written on
    /// error.
    pub fn put_app_state_batch(&self, entries: &[(&str, serde_json::Value)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let owned: Vec<(String, &serde_json::Value)> = entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), value))
            .collect();
        self.put_many(APP_STATE, &owned)?;
        // One bump for the whole batch: caches captured
        // before it invalidate once, and a cache updated
        // from the batch tags the post-batch generation.
        self.bump_app_state_generation();
        Ok(())
    }

    /// Load one app-layer state blob stored by
    /// [`Store::put_app_state`], or `None` if none was stored.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value cannot be decrypted
    /// or deserialised.
    pub fn get_app_state<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.get(APP_STATE, key)
    }

    // slice3: conversation-DAG persistence. Keys are
    // `conversation_id:commit_id`; ids must not contain the
    // separator or the prefix scan would alias conversations.

    fn dag_key(conversation_id: &str, commit_id: &str) -> Result<String> {
        if conversation_id.is_empty()
            || commit_id.is_empty()
            || conversation_id.contains(':')
            || commit_id.contains(':')
        {
            return Err(crate::StoreError::Invalid(
                "dag ids must be non-empty and contain no ':'".into(),
            ));
        }
        Ok(format!("{conversation_id}:{commit_id}"))
    }

    /// Store one DAG commit (idempotent: same id, same content).
    ///
    /// # Errors
    /// Returns an error on a bad id or a write failure.
    pub fn put_dag_commit(&self, record: &DagCommitRecord) -> Result<()> {
        let key = Self::dag_key(&record.conversation_id, &record.commit_id)?;
        self.put(DAG_COMMITS, &key, record)
    }

    /// Store many DAG commits in one write transaction /
    /// one commit; callers pass only commits not already
    /// persisted.
    ///
    /// # Errors
    /// Returns an error on a bad id or a write failure;
    /// nothing is written on error.
    pub fn put_dag_commits(&self, records: &[DagCommitRecord]) -> Result<()> {
        let mut entries = Vec::with_capacity(records.len());
        for record in records {
            entries.push((
                Self::dag_key(&record.conversation_id, &record.commit_id)?,
                record,
            ));
        }
        self.put_many(DAG_COMMITS, &entries)
    }

    /// One DAG commit by id, if held.
    ///
    /// # Errors
    /// Returns an error on a bad id or a read failure.
    pub fn get_dag_commit(
        &self,
        conversation_id: &str,
        commit_id: &str,
    ) -> Result<Option<DagCommitRecord>> {
        let key = Self::dag_key(conversation_id, commit_id)?;
        self.get(DAG_COMMITS, &key)
    }

    /// Every held commit of one DAG conversation, decrypting
    /// only that conversation's prefix range. Order is key
    /// order; the messaging layer re-orders causally on load.
    ///
    /// # Errors
    /// Returns an error on a bad id or a read failure.
    pub fn list_dag_commits(&self, conversation_id: &str) -> Result<Vec<DagCommitRecord>> {
        if conversation_id.is_empty() || conversation_id.contains(':') {
            return Err(crate::StoreError::Invalid(
                "dag conversation id must be non-empty and contain no ':'".into(),
            ));
        }
        let prefix = format!("{conversation_id}:");
        let guard = self.lock_key();
        let txn = self.db.begin_read()?;
        let t = txn.open_table(DAG_COMMITS)?;
        let mut out = Vec::new();
        for item in t.range(prefix.as_str()..)? {
            let (k, v) = item?;
            let key = k.value();
            if !key.starts_with(&prefix) {
                break;
            }
            let json = decrypt_record_json(DAG_COMMITS.name(), key, v.value(), &guard)?;
            out.push(serde_json::from_slice(&json)?);
        }
        Ok(out)
    }

    /// Delete one DAG commit (checkpoint pruning).
    ///
    /// # Errors
    /// Returns an error on a bad id or a write failure.
    pub fn delete_dag_commit(&self, conversation_id: &str, commit_id: &str) -> Result<()> {
        let key = Self::dag_key(conversation_id, commit_id)?;
        self.remove(DAG_COMMITS, &key)
    }

    /// Delete every commit of one DAG conversation (group
    /// deleted locally). Returns rows removed.
    ///
    /// # Errors
    /// Returns an error on a bad id or a write failure.
    pub fn delete_dag_conversation(&self, conversation_id: &str) -> Result<usize> {
        let records = self.list_dag_commits(conversation_id)?;
        // One transaction for the whole conversation, not
        // one fsync'd commit per commit row.
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(DAG_COMMITS)?;
            for record in &records {
                let key = Self::dag_key(conversation_id, &record.commit_id)?;
                t.remove(key.as_str())?;
            }
        }
        txn.commit()?;
        Ok(records.len())
    }

    /// Store per-group DAG meta, keyed by app conversation id.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub fn put_dag_meta(&self, meta: &DagMetaRecord) -> Result<()> {
        self.put(DAG_META, &meta.app_conversation_id, meta)
    }

    /// Per-group DAG meta, if any.
    ///
    /// # Errors
    /// Returns an error if the read fails.
    pub fn get_dag_meta(&self, app_conversation_id: &str) -> Result<Option<DagMetaRecord>> {
        self.get(DAG_META, app_conversation_id)
    }

    /// Every group's DAG meta (startup hydration / tick scan).
    ///
    /// # Errors
    /// Returns an error if the read fails.
    pub fn list_dag_metas(&self) -> Result<Vec<DagMetaRecord>> {
        self.list(DAG_META)
    }

    /// Delete per-group DAG meta.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub fn delete_dag_meta(&self, app_conversation_id: &str) -> Result<()> {
        self.remove(DAG_META, app_conversation_id)
    }

    /// Every value table as decrypted JSON, keyed by table name
    /// then record key — the backup snapshot (contacts,
    /// conversations, messages, groups, reactions, drafts,
    /// scheduled, sticker packs, polls, emoji sets, settings,
    /// media metadata and app-state history blobs), with the
    /// archive never-export filter applied (see
    /// [`crate::archive_filter`]: own push registration/private
    /// keys, linked-device books, app-lock PIN verifier, TURN
    /// credential, peers' push endpoints and local paths never
    /// leave). Index tables are derived and excluded; they are
    /// rebuilt on import. The caller must encrypt this before
    /// it leaves the device: it is plaintext.
    ///
    /// # Errors
    ///
    /// Returns an error if any value cannot be decrypted.
    pub fn export_all_tables(&self) -> Result<BTreeMap<String, Vec<(String, serde_json::Value)>>> {
        // The return type materialises the snapshot by
        // design, but rows stream in one at a time through
        // the backup path: peak memory is the snapshot plus
        // one record, not the snapshot plus a second
        // whole-table plaintext copy. Callers that do not
        // need the map should use
        // [`Store::for_each_backup_row`] directly.
        let mut out: BTreeMap<String, Vec<(String, serde_json::Value)>> = VALUE_TABLES
            .iter()
            .map(|table| (table.name().to_string(), Vec::new()))
            .collect();
        self.for_each_backup_row(|table, key, json| {
            let value: serde_json::Value = serde_json::from_slice(json)?;
            out.entry(table.to_string())
                .or_default()
                .push((key.to_string(), value));
            Ok::<(), crate::StoreError>(())
        })
        .map_err(|error| match error {
            BackupStreamError::Store(error) | BackupStreamError::Callback(error) => error,
        })?;
        Ok(out)
    }

    /// Restore a snapshot from [`Store::export_all_tables`].
    /// With `replace`, every value and index table is cleared
    /// first (Signal restore semantics: the backup becomes the
    /// whole store, no stale records survive), all in one write
    /// transaction so a failure rolls back. Unknown table names
    /// are rejected before anything is written. Message indexes
    /// are rebuilt from the restored messages. Returns the
    /// number of records written.
    ///
    /// # Errors
    ///
    /// Returns an error on an unknown table or a write failure.
    // Keep restore validation and writes together in one atomic transaction.
    #[allow(clippy::too_many_lines)]
    pub fn import_all_tables(
        &self,
        tables: &BTreeMap<String, Vec<(String, serde_json::Value)>>,
        replace: bool,
    ) -> Result<usize> {
        for name in tables.keys() {
            if !VALUE_TABLES.iter().any(|t| t.name() == name) {
                return Err(crate::StoreError::Invalid(format!(
                    "unknown backup table {name}"
                )));
            }
        }
        // Archive never-export filter, import side: an old
        // (pre-filter) or hostile snapshot must not resurrect
        // the exporting device's push registration/private
        // keys, linked-device book, app-lock PIN verifier,
        // TURN credential, peers' push endpoints or local
        // paths on this device. Dropped rows are not counted
        // in the returned written total.
        let filtered: BTreeMap<String, Vec<(String, serde_json::Value)>> = tables
            .iter()
            .map(|(name, rows)| {
                let rows = rows
                    .iter()
                    .filter(|(key, _)| archive_row_allowed(name, key))
                    .map(|(key, value)| {
                        let mut value = value.clone();
                        scrub_archive_row(&mut value);
                        (key.clone(), value)
                    })
                    .collect();
                (name.clone(), rows)
            })
            .collect();
        let tables = &filtered;
        // Validate every row (typed parse + key/identity
        // match) and reject duplicate keys before opening
        // the transaction: duplicates would leave index
        // entries for superseded versions, and unvalidated
        // rows could commit a store no read can open.
        for (name, rows) in tables {
            let mut seen = std::collections::HashSet::new();
            for (key, value) in rows {
                if !seen.insert(key.as_str()) {
                    return Err(crate::StoreError::Invalid(format!(
                        "duplicate backup row {name}:{key}"
                    )));
                }
                let json = Zeroizing::new(serde_json::to_vec(value)?);
                validate_backup_row(name, key, &json)?;
            }
        }
        let guard = self.lock_key();
        let mut written = 0usize;
        let txn = self.db.begin_write()?;
        {
            if replace {
                for table in VALUE_TABLES.iter().chain(
                    [
                        MSG_BY_CONV,
                        WORD_INDEX,
                        TRIGRAM_INDEX,
                        TYPO_INDEX,
                        MEDIA_BY_CONV,
                        MEDIA_BY_HASH,
                    ]
                    .iter(),
                ) {
                    // retain, not collect-then-remove: clearing
                    // a large store must not allocate every
                    // key in it first.
                    let mut t = txn.open_table(*table)?;
                    t.retain(|_, _| false)?;
                }
            }
            let subkeys = IndexSubkeys::derive(&guard);
            if !replace {
                // Overwritten messages/media must lose their
                // old index entries first, or search keeps
                // finding replaced bodies and hash lookup
                // keeps answering for replaced media.
                if let Some(rows) = tables.get(MESSAGES.name()) {
                    for (key, _) in rows {
                        if let Some(old) =
                            Self::existing_record::<MessageRecord>(&txn, MESSAGES, key, &guard)?
                        {
                            Self::remove_message_indexes(&txn, &old, &subkeys)?;
                        }
                    }
                }
                if let Some(rows) = tables.get(MEDIA.name()) {
                    let mut index = txn.open_table(MEDIA_BY_HASH)?;
                    for (key, _) in rows {
                        if let Some(old) =
                            Self::existing_record::<MediaRecord>(&txn, MEDIA, key, &guard)?
                        {
                            let old_key = format!("{}:{}", old.blake3_hex, old.id);
                            index.remove(old_key.as_str())?;
                        }
                    }
                }
            }
            for table in VALUE_TABLES {
                let Some(rows) = tables.get(table.name()) else {
                    continue;
                };
                let mut t = txn.open_table(table)?;
                for (key, value) in rows {
                    let json = Zeroizing::new(serde_json::to_vec(value)?);
                    let mut aad = table.name().as_bytes().to_vec();
                    aad.push(b':');
                    aad.extend_from_slice(key.as_bytes());
                    let ciphertext = encrypt(&guard, &json, &aad)?;
                    t.insert(key.as_str(), ciphertext.as_slice())?;
                    written += 1;
                }
            }
            if let Some(rows) = tables.get(MESSAGES.name()) {
                for (_, value) in rows {
                    let message: MessageRecord = serde_json::from_value(value.clone())?;
                    Self::insert_message_indexes(&txn, &message, &subkeys)?;
                }
            }
            if let Some(rows) = tables.get(MEDIA.name()) {
                let mut index = txn.open_table(MEDIA_BY_HASH)?;
                for (_, value) in rows {
                    let media: MediaRecord = serde_json::from_value(value.clone())?;
                    let key = format!("{}:{}", media.blake3_hex, media.id);
                    index.insert(key.as_str(), media.id.as_bytes())?;
                }
            }
        }
        txn.commit()?;
        // A restore can replace every contact (verified
        // flags and names included) without going through
        // `put_contact`: bump so contact-keyed caches drop.
        // App-state blobs are replaced the same way.
        self.bump_contacts_generation();
        self.bump_app_state_generation();
        Ok(written)
    }

    /// Stream every value-table row to `visit` one at a time —
    /// `(table, key, decrypted JSON)` — without materialising the
    /// snapshot. This is the backup-export path: peak memory is
    /// one record, however large the history. Index tables are
    /// derived and excluded, exactly as in
    /// [`Store::export_all_tables`], and the archive
    /// never-export filter ([`crate::archive_filter`]) is
    /// applied here so no caller can seal device-bound rows by
    /// forgetting it. The returned count is rows actually
    /// visited (after filtering). The caller must encrypt rows
    /// before they leave the device: they are plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`BackupStreamError::Store`] if a value cannot be
    /// decrypted, or [`BackupStreamError::Callback`] with the
    /// visitor's own error (for example a backup write failure).
    pub fn for_each_backup_row<E>(
        &self,
        mut visit: impl FnMut(&str, &str, &[u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<usize, BackupStreamError<E>> {
        let guard = self.lock_key();
        let txn = self.db.begin_read().map_err(crate::StoreError::from)?;
        let mut visited = 0usize;
        for table in VALUE_TABLES {
            let t = txn.open_table(table).map_err(crate::StoreError::from)?;
            for item in t.iter().map_err(crate::StoreError::from)? {
                let (key, ciphertext) = item.map_err(crate::StoreError::from)?;
                let key = key.value();
                let mut aad = table.name().as_bytes().to_vec();
                aad.push(b':');
                aad.extend_from_slice(key.as_bytes());
                if !archive_row_allowed(table.name(), key) {
                    continue;
                }
                let json = Zeroizing::new(
                    decrypt(&guard, ciphertext.value(), &aad).map_err(crate::StoreError::from)?,
                );
                // Field-level scrub (TURN credential, peers'
                // push endpoints, local paths, device ids).
                // Rows are store-written JSON; a row that does
                // not parse is passed through untouched so the
                // caller's typed validation reports it exactly
                // as before, never silently rewritten.
                let scrubbed;
                let json: &[u8] = match serde_json::from_slice::<serde_json::Value>(&json) {
                    Ok(mut value) => {
                        if scrub_archive_row(&mut value) > 0 {
                            scrubbed = Zeroizing::new(
                                serde_json::to_vec(&value).map_err(crate::StoreError::from)?,
                            );
                            &scrubbed
                        } else {
                            &json
                        }
                    }
                    Err(_) => &json,
                };
                visit(table.name(), key, json).map_err(BackupStreamError::Callback)?;
                visited += 1;
            }
        }
        Ok(visited)
    }

    /// Restore rows produced one at a time by `produce` — the
    /// streaming counterpart of [`Store::import_all_tables`] for
    /// backup import, so restoring a multi-gigabyte history never
    /// holds the snapshot in RAM. With `replace`, every value and
    /// index table is cleared first (Signal restore semantics) in
    /// the same single write transaction: if `produce` fails, the
    /// transaction is dropped uncommitted and the store is
    /// untouched. Message indexes are rebuilt per message row as
    /// it is written. Returns the number of records written.
    ///
    /// # Errors
    ///
    /// Returns [`BackupStreamError::Store`] on an unknown table
    /// or a write failure, or [`BackupStreamError::Callback`]
    /// with the producer's own error (for example a corrupt
    /// backup stream).
    pub fn import_backup_rows<E>(
        &self,
        replace: bool,
        produce: impl FnOnce(&mut BackupRowWriter<'_>) -> std::result::Result<(), E>,
    ) -> std::result::Result<usize, BackupStreamError<E>> {
        let guard = self.lock_key();
        let txn = self.db.begin_write().map_err(crate::StoreError::from)?;
        if replace {
            for table in VALUE_TABLES.iter().chain(
                [
                    MSG_BY_CONV,
                    WORD_INDEX,
                    TRIGRAM_INDEX,
                    TYPO_INDEX,
                    MEDIA_BY_CONV,
                    MEDIA_BY_HASH,
                ]
                .iter(),
            ) {
                let mut t = txn.open_table(*table).map_err(crate::StoreError::from)?;
                t.retain(|_, _| false).map_err(crate::StoreError::from)?;
            }
        }
        let mut writer = BackupRowWriter {
            txn: &txn,
            subkeys: IndexSubkeys::derive(&guard),
            store_key: Zeroizing::new(*guard),
            written: 0,
            failed: false,
        };
        produce(&mut writer).map_err(BackupStreamError::Callback)?;
        if writer.failed {
            // A producer that ignored a write_row error
            // must not commit a partial (possibly wiped)
            // store.
            return Err(BackupStreamError::Store(crate::StoreError::Invalid(
                "backup producer ignored a row write error; restore rolled back".into(),
            )));
        }
        let written = writer.written;
        txn.commit().map_err(crate::StoreError::from)?;
        // Streaming restore, same rule as
        // `import_all_tables`: contacts and app-state blobs
        // may have been replaced wholesale, so both cache
        // generations drop.
        self.bump_contacts_generation();
        self.bump_app_state_generation();
        Ok(written)
    }
}

/// Typed-validate one backup row and check its key against
/// the record's embedded identity. Every table is parsed
/// into its record type (`app_state` blobs must at least be
/// valid JSON): a corrupt-but-decryptable backup must fail
/// the restore transaction, never commit rows that brick
/// every later read (a malformed pending-reaction row even
/// bricks `Store::open`, which parses that table). The key
/// check matters because indexes are built from embedded
/// ids while values are stored under the supplied key — a
/// mismatch restores records no lookup can find. Returns
/// the parsed message/media record for index rebuilding.
fn validate_backup_row(
    table: &str,
    key: &str,
    json: &[u8],
) -> Result<(Option<MessageRecord>, Option<MediaRecord>)> {
    if key.is_empty() || key.contains('\0') {
        return Err(crate::StoreError::Invalid(format!(
            "backup row in {table} has an empty or NUL-containing key"
        )));
    }
    let expected: Option<String> = match table {
        "contacts" => Some(
            serde_json::from_slice::<ContactRecord>(json)?
                .peer_id
                .clone(),
        ),
        "conversations" => Some(serde_json::from_slice::<ConversationRecord>(json)?.id),
        "groups" => Some(serde_json::from_slice::<GroupRecord>(json)?.id),
        "settings" => {
            serde_json::from_slice::<SettingsRecord>(json)?;
            Some("settings".to_string())
        }
        "reactions" => {
            let r: ReactionRecord = serde_json::from_slice(json)?;
            Some(format!("{}:{}:{}", r.message_id, r.peer_id, r.emoji))
        }
        "pending_reactions" => {
            let r: PendingReactionRecord = serde_json::from_slice(json)?;
            // Legacy pre-fan-out key is accepted: open-time
            // migration re-keys it after restore.
            if key == Store::legacy_pending_reaction_key(&r.message_id, &r.emoji) {
                return Ok((None, None));
            }
            Some(Store::pending_reaction_key(
                &r.message_id,
                &r.peer_id,
                &r.emoji,
            ))
        }
        "pending_group_deliveries" => {
            let r: PendingGroupDeliveryRecord = serde_json::from_slice(json)?;
            Some(Store::pending_group_delivery_key(
                &r.group_id,
                &r.message_id,
                &r.member_id,
            ))
        }
        "scheduled_messages" => Some(
            serde_json::from_slice::<ScheduledMessageRecord>(json)?
                .id
                .clone(),
        ),
        "drafts" => Some(
            serde_json::from_slice::<DraftRecord>(json)?
                .conversation_id
                .clone(),
        ),
        "sticker_packs" => Some(serde_json::from_slice::<StickerPackRecord>(json)?.pack_id),
        "polls" => Some(serde_json::from_slice::<PollRecord>(json)?.poll_id.clone()),
        "emoji_sets" => Some(serde_json::from_slice::<EmojiSetRecord>(json)?.set_id),
        "app_state" => {
            serde_json::from_slice::<serde_json::Value>(json)?;
            None
        }
        // slice3: DAG rows validate against their embedded ids.
        "dag_commits" => {
            let r: DagCommitRecord = serde_json::from_slice(json)?;
            Some(format!("{}:{}", r.conversation_id, r.commit_id))
        }
        "dag_meta" => Some(serde_json::from_slice::<DagMetaRecord>(json)?.app_conversation_id),
        "messages" => {
            let message: MessageRecord = serde_json::from_slice(json)?;
            if message.id != key {
                return Err(crate::StoreError::Invalid(format!(
                    "backup message key {key} does not match record id {}",
                    message.id
                )));
            }
            return Ok((Some(message), None));
        }
        "media" => {
            let media: MediaRecord = serde_json::from_slice(json)?;
            if media.id != key {
                return Err(crate::StoreError::Invalid(format!(
                    "backup media key {key} does not match record id {}",
                    media.id
                )));
            }
            return Ok((None, Some(media)));
        }
        other => {
            return Err(crate::StoreError::Invalid(format!(
                "unknown backup table {other}"
            )));
        }
    };
    if let Some(expected) = expected
        && expected != key
    {
        return Err(crate::StoreError::Invalid(format!(
            "backup row key {key} in {table} does not match record identity {expected}"
        )));
    }
    Ok((None, None))
}

/// Failure of a streaming backup row transfer
/// ([`Store::for_each_backup_row`] / [`Store::import_backup_rows`]):
/// either the store itself, or the caller's visitor/producer.
#[derive(Debug)]
pub enum BackupStreamError<E> {
    /// The store could not read or write a row.
    Store(crate::StoreError),
    /// The caller's callback failed.
    Callback(E),
}

impl<E: std::fmt::Display> std::fmt::Display for BackupStreamError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::Callback(e) => write!(f, "{e}"),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for BackupStreamError<E> {}

impl<E> From<crate::StoreError> for BackupStreamError<E> {
    fn from(error: crate::StoreError) -> Self {
        Self::Store(error)
    }
}

/// Row sink handed to the producer of
/// [`Store::import_backup_rows`]. Rows are encrypted and written
/// as they arrive; nothing is buffered beyond one record.
pub struct BackupRowWriter<'a> {
    txn: &'a WriteTransaction,
    store_key: Zeroizing<[u8; 32]>,
    /// Derived once for the whole restore, not per message row.
    subkeys: IndexSubkeys,
    written: usize,
    /// Set by any failed `write_row`; checked before
    /// commit so an ignored error cannot commit a
    /// partial restore.
    failed: bool,
}

impl BackupRowWriter<'_> {
    /// Write one decrypted-JSON row into `table` under `key`,
    /// rebuilding message indexes for message rows.
    ///
    /// # Errors
    ///
    /// Returns an error on an unknown table name, malformed
    /// message JSON, or a write failure.
    pub fn write_row(&mut self, table: &str, key: &str, json: &[u8]) -> Result<()> {
        let result = self.write_row_inner(table, key, json);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn write_row_inner(&mut self, table: &str, key: &str, json: &[u8]) -> Result<()> {
        let definition = VALUE_TABLES
            .iter()
            .find(|t| t.name() == table)
            .ok_or_else(|| crate::StoreError::Invalid(format!("unknown backup table {table}")))?;
        // Archive never-export filter, import side (mirrors
        // export): never-export rows from an old/hostile
        // archive are dropped, not written and not counted;
        // never-export fields are scrubbed before validation.
        // Media rows keep `local_path` — the producer rewrites
        // it to the file it just restored under this device's
        // downloads (or nulls it) and must not pass an
        // archive-supplied path through (see
        // `scrub_archive_row_keep_local_path`).
        if !archive_row_allowed(table, key) {
            return Ok(());
        }
        let scrubbed;
        let json: &[u8] = match serde_json::from_slice::<serde_json::Value>(json) {
            Ok(mut value) => {
                let removed = if table == "media" {
                    scrub_archive_row_keep_local_path(&mut value)
                } else {
                    scrub_archive_row(&mut value)
                };
                if removed > 0 {
                    scrubbed = Zeroizing::new(serde_json::to_vec(&value)?);
                    &scrubbed
                } else {
                    json
                }
            }
            Err(_) => json,
        };
        // Typed-validate every row and its key before
        // writing anything (see `validate_backup_row`).
        let (message, media) = validate_backup_row(table, key, json)?;
        // An overwritten record loses its old index entries
        // first (see `Store::existing_record`).
        if message.is_some()
            && let Some(old) =
                Store::existing_record::<MessageRecord>(self.txn, MESSAGES, key, &self.store_key)?
        {
            Store::remove_message_indexes(self.txn, &old, &self.subkeys)?;
        }
        if media.is_some()
            && let Some(old) =
                Store::existing_record::<MediaRecord>(self.txn, MEDIA, key, &self.store_key)?
        {
            let mut index = self.txn.open_table(MEDIA_BY_HASH)?;
            let old_key = format!("{}:{}", old.blake3_hex, old.id);
            index.remove(old_key.as_str())?;
        }
        let mut aad = table.as_bytes().to_vec();
        aad.push(b':');
        aad.extend_from_slice(key.as_bytes());
        let ciphertext = encrypt(&self.store_key, json, &aad)?;
        {
            let mut t = self.txn.open_table(*definition)?;
            t.insert(key, ciphertext.as_slice())?;
        }
        if let Some(message) = &message {
            Store::insert_message_indexes(self.txn, message, &self.subkeys)?;
        }
        if let Some(media) = &media {
            let mut index = self.txn.open_table(MEDIA_BY_HASH)?;
            let index_key = format!("{}:{}", media.blake3_hex, media.id);
            index.insert(index_key.as_str(), media.id.as_bytes())?;
        }
        self.written += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::ContactRecord;

    /// A fresh, unique directory for one test's database file, plus
    /// the path of the file inside it.
    ///
    /// Unique per test — never a fixed or process-id-only path in the
    /// shared temp dir. redb takes an exclusive byte-range lock on
    /// the database file (on Windows, `LockFile` over the whole
    /// file), so two tests must never share a path, and a stale file
    /// from an earlier run must never be reused. The directory is
    /// removed when the guard drops; declare the guard before the
    /// `Store`, so the store — which releases the lock on drop — is
    /// dropped first.
    fn temp_db(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir for store test");
        let path = dir.path().join(format!("{name}.redb"));
        (dir, path)
    }

    fn message(id: &str, conv: &str, body: &str, sent_millis: u64) -> MessageRecord {
        MessageRecord {
            id: id.to_string(),
            conversation_id: conv.to_string(),
            sender_id: "peer-1".into(),
            kind: "text".into(),
            body: body.to_string(),
            reply_to: None,
            media_id: None,
            sent_millis,
            status: "sent".into(),
            edited_millis: None,
            forwarded_from: None,
            expires_at_millis: None,
        }
    }

    #[test]
    fn store_reports_its_path_and_file_size() {
        let (_dir, path) = temp_db("path-and-size");
        let store = Store::open(&path, zeroize::Zeroizing::new([42u8; 32])).unwrap();
        assert_eq!(store.path(), path.as_path());
        assert!(
            store.file_size_bytes().unwrap() > 0,
            "an opened store's database file must have a nonzero size"
        );
    }

    #[test]
    fn contacts_round_trip_and_encryption_at_rest() {
        let (_dir, path) = temp_db("contacts");
        let store = Store::open(&path, zeroize::Zeroizing::new([42u8; 32])).unwrap();
        let contact = ContactRecord {
            peer_id: "peer-1".into(),
            display_name: "Alice".into(),
            safety_number: None,
            verified: false,
            blocked: false,
            push_endpoint: None,
            created_millis: 1,
        };
        store.put_contact(&contact).unwrap();
        assert_eq!(store.get_contact("peer-1").unwrap(), Some(contact));
        assert!(store.get_contact("nobody").unwrap().is_none());
        // The file on disk must not contain the plaintext name.
        // Close the store first: redb holds an exclusive byte-range
        // lock on the database file, and on Windows reading the
        // locked region through another handle fails with
        // ERROR_LOCK_VIOLATION (33). On Unix the lock is advisory,
        // which is why this only failed on Windows.
        drop(store);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"Alice"));
    }

    #[test]
    fn contacts_generation_bumps_on_contact_mutation_and_restore() {
        let (_dir, path) = temp_db("contacts-generation");
        let store = Store::open(&path, zeroize::Zeroizing::new([42u8; 32])).unwrap();
        let start = store.contacts_generation();
        let mut contact = ContactRecord {
            peer_id: "peer-1".into(),
            display_name: "Alice".into(),
            safety_number: None,
            verified: false,
            blocked: false,
            push_endpoint: None,
            created_millis: 1,
        };
        store.put_contact(&contact).unwrap();
        assert_eq!(store.contacts_generation(), start + 1);
        // The verified-flag flip path is a plain put: it
        // must invalidate contact-keyed caches too.
        contact.verified = true;
        store.put_contact(&contact).unwrap();
        assert_eq!(store.contacts_generation(), start + 2);
        // Unrelated writes do not invalidate.
        store
            .put_message(&message("m1", "c1", "hello", 10))
            .unwrap();
        assert_eq!(store.contacts_generation(), start + 2);
        store.delete_contact("peer-1").unwrap();
        assert_eq!(store.contacts_generation(), start + 3);
        // Backup restore replaces contacts without
        // `put_contact`: both import paths bump.
        let snapshot = store.export_all_tables().unwrap();
        store.import_all_tables(&snapshot, true).unwrap();
        assert_eq!(store.contacts_generation(), start + 4);
        store
            .import_backup_rows::<()>(true, |_writer| Ok(()))
            .unwrap();
        assert_eq!(store.contacts_generation(), start + 5);
    }

    #[test]
    fn app_state_batch_round_trips_and_empty_is_noop() {
        let (_dir, path) = temp_db("app-state-batch");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let start = store.app_state_generation();
        store.put_app_state_batch(&[]).unwrap();
        assert_eq!(
            store.app_state_generation(),
            start,
            "empty batch writes nothing and must not invalidate caches"
        );
        store
            .put_app_state_batch(&[
                ("book_a", serde_json::json!({"n": 1})),
                ("book_b", serde_json::json!(["x", "y"])),
            ])
            .unwrap();
        assert_eq!(
            store.app_state_generation(),
            start + 1,
            "one bump per batch, not per blob"
        );
        let a: serde_json::Value = store.get_app_state("book_a").unwrap().unwrap();
        assert_eq!(a, serde_json::json!({"n": 1}));
        let b: Vec<String> = store.get_app_state("book_b").unwrap().unwrap();
        assert_eq!(b, vec!["x".to_string(), "y".to_string()]);
        // Batch overwrite replaces, single-put reads see it.
        store
            .put_app_state_batch(&[("book_a", serde_json::json!({"n": 2}))])
            .unwrap();
        let a: serde_json::Value = store.get_app_state("book_a").unwrap().unwrap();
        assert_eq!(a, serde_json::json!({"n": 2}));
        // Single puts bump too, and a reopened store is a
        // new instance: cache keys must not alias.
        store
            .put_app_state("book_a", &serde_json::json!({"n": 3}))
            .unwrap();
        assert_eq!(store.app_state_generation(), start + 3);
        let instance = store.instance_id();
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        assert_ne!(reopened.instance_id(), instance);
    }

    #[test]
    fn export_import_all_tables_replace_rebuilds_indexes() {
        let (_dir, path) = temp_db("backup-tables");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "c1", "hello backup", 10))
            .unwrap();
        store.put_app_state("known_peers", &"peer-blob").unwrap();
        let snapshot = store.export_all_tables().unwrap();
        assert_eq!(snapshot["messages"].len(), 1);
        assert_eq!(snapshot["app_state"].len(), 1);
        // Stale record added after the snapshot must not survive
        // a replace-restore.
        store
            .put_message(&message("m2", "c1", "stale", 20))
            .unwrap();
        let written = store.import_all_tables(&snapshot, true).unwrap();
        assert!(written >= 2);
        assert_eq!(store.list_messages().unwrap().len(), 1);
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );
        // Index rebuilt: conversation scan finds the message.
        assert_eq!(store.list_messages_for("c1").unwrap().len(), 1);
        // Unknown table rejected, store untouched.
        let mut bad = snapshot.clone();
        bad.insert("nope".into(), Vec::new());
        assert!(store.import_all_tables(&bad, true).is_err());
        assert_eq!(store.list_messages().unwrap().len(), 1);
    }

    #[test]
    fn streaming_backup_rows_round_trip_and_rollback() {
        let (_dir, path) = temp_db("backup-streaming");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "c1", "hello streaming", 10))
            .unwrap();
        store.put_app_state("known_peers", &"peer-blob").unwrap();
        // Export one row at a time.
        let mut rows: Vec<(String, String, Vec<u8>)> = Vec::new();
        let visited = store
            .for_each_backup_row(|table, key, json| -> std::result::Result<(), String> {
                rows.push((table.to_string(), key.to_string(), json.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(visited, rows.len());
        assert!(rows.iter().any(|(t, _, _)| t == "messages"));
        // Stale record must not survive a streaming replace.
        store
            .put_message(&message("m2", "c1", "stale", 20))
            .unwrap();
        let written = store
            .import_backup_rows(true, |writer| -> std::result::Result<(), String> {
                for (table, key, json) in &rows {
                    writer
                        .write_row(table, key, json)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(written, rows.len());
        assert_eq!(store.list_messages().unwrap().len(), 1);
        assert_eq!(store.list_messages_for("c1").unwrap().len(), 1);
        // Producer failure rolls the whole restore back.
        let result = store.import_backup_rows(true, |writer| -> std::result::Result<(), String> {
            writer
                .write_row("app_state", "known_peers", b"\"replaced\"")
                .map_err(|e| e.to_string())?;
            Err("corrupt stream".to_string())
        });
        assert!(result.is_err());
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );
        assert_eq!(store.list_messages().unwrap().len(), 1);
    }

    #[test]
    fn backup_import_rejects_poisoned_rows_and_ignored_errors() {
        let (_dir, path) = temp_db("backup-poison");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "c1", "keep me", 10))
            .unwrap();
        let snapshot = store.export_all_tables().unwrap();
        // Malformed non-message row: replace must roll back.
        let mut bad = snapshot.clone();
        bad.insert(
            "contacts".into(),
            vec![("x".into(), serde_json::json!({"x": 42}))],
        );
        assert!(store.import_all_tables(&bad, true).is_err());
        assert_eq!(store.list_messages().unwrap().len(), 1);
        // Key/identity mismatch.
        let mut bad = snapshot.clone();
        bad.insert(
            "messages".into(),
            vec![("other".into(), snapshot["messages"][0].1.clone())],
        );
        assert!(store.import_all_tables(&bad, true).is_err());
        assert_eq!(store.list_messages().unwrap().len(), 1);
        // Duplicate keys.
        let mut bad = snapshot.clone();
        let row = snapshot["messages"][0].clone();
        bad.insert("messages".into(), vec![row.clone(), row]);
        assert!(store.import_all_tables(&bad, true).is_err());
        assert_eq!(store.list_messages().unwrap().len(), 1);
        // Producer ignoring a write_row error cannot commit
        // a wiped store.
        let result = store.import_backup_rows(true, |writer| -> std::result::Result<(), String> {
            let _ = writer.write_row("contacts", "x", b"{\"x\":42}");
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(store.list_messages().unwrap().len(), 1);
    }

    #[test]
    fn dag_tables_round_trip_prune_and_backup() {
        // slice3: DAG commit/meta tables.
        let (_dir, path) = temp_db("dag-tables");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let commit = |conv: &str, id: &str, lamport: u64| DagCommitRecord {
            conversation_id: conv.into(),
            commit_id: id.into(),
            lamport,
            author: "alice".into(),
            payload_json: format!("{{\"id\":\"{id}\"}}"),
        };
        store
            .put_dag_commits(&[
                commit("conv-a", "c1", 0),
                commit("conv-a", "c2", 1),
                commit("conv-b", "c9", 0),
            ])
            .unwrap();
        assert_eq!(store.list_dag_commits("conv-a").unwrap().len(), 2);
        assert_eq!(
            store
                .get_dag_commit("conv-a", "c2")
                .unwrap()
                .unwrap()
                .lamport,
            1
        );
        assert!(store.put_dag_commit(&commit("bad:id", "c1", 0)).is_err());
        let meta = DagMetaRecord {
            app_conversation_id: "group-1".into(),
            dag_conversation_id: "conv-a".into(),
            heads: vec!["c2".into()],
            commit_count: 2,
            checkpoint_id: None,
            clone_total: 0,
            updated_millis: 42,
            epoch_binding_hex: "ab".into(),
        };
        store.put_dag_meta(&meta).unwrap();
        assert_eq!(store.get_dag_meta("group-1").unwrap(), Some(meta));
        assert_eq!(store.list_dag_metas().unwrap().len(), 1);
        // Backup snapshot carries the DAG tables and validates.
        let snapshot = store.export_all_tables().unwrap();
        assert_eq!(snapshot["dag_commits"].len(), 3);
        assert_eq!(snapshot["dag_meta"].len(), 1);
        // Prune + delete conversation.
        store.delete_dag_commit("conv-a", "c1").unwrap();
        assert_eq!(store.list_dag_commits("conv-a").unwrap().len(), 1);
        assert_eq!(store.delete_dag_conversation("conv-b").unwrap(), 1);
        store.delete_dag_meta("group-1").unwrap();
        assert_eq!(store.get_dag_meta("group-1").unwrap(), None);
        // Debug never prints payload.
        assert!(!format!("{:?}", commit("conv-a", "c1", 0)).contains("payload_json\":"));
    }

    #[test]
    fn app_state_round_trip_encrypted_and_rekeyed() {
        let (_dir, path) = temp_db("app-state");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let peers = std::collections::HashMap::from([(
            "peer-1".to_string(),
            "aether2:secret-invite".to_string(),
        )]);
        store.put_app_state("known_peers", &peers).unwrap();
        assert_eq!(
            store
                .get_app_state::<std::collections::HashMap<String, String>>("known_peers")
                .unwrap(),
            Some(peers)
        );
        assert_eq!(store.get_app_state::<String>("never-stored").unwrap(), None);
        // Rekey carries app-state blobs too (APP_STATE is a value
        // table), and the plaintext invite never hits disk.
        store.rekey(zeroize::Zeroizing::new([8u8; 32])).unwrap();
        assert!(
            store
                .get_app_state::<std::collections::HashMap<String, String>>("known_peers")
                .unwrap()
                .is_some()
        );
        drop(store);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(13).any(|w| w == b"secret-invite"));
    }

    #[test]
    fn rekey_moves_all_records_to_the_new_key() {
        let (_dir, path) = temp_db("rekey");
        let store = Store::open(&path, zeroize::Zeroizing::new([11u8; 32])).unwrap();
        let contact = ContactRecord {
            peer_id: "peer-1".into(),
            display_name: "Alice".into(),
            safety_number: None,
            verified: false,
            blocked: false,
            push_endpoint: None,
            created_millis: 1,
        };
        store.put_contact(&contact).unwrap();
        store
            .put_message(&message("m1", "conv-a", "secret body", 100))
            .unwrap();
        store.put_settings(&SettingsRecord::default()).unwrap();
        // Re-key to a different key: every record must survive, and
        // the old key must no longer open the store.
        store.rekey(zeroize::Zeroizing::new([22u8; 32])).unwrap();
        assert_eq!(store.get_contact("peer-1").unwrap(), Some(contact));
        assert_eq!(
            store.get_message("m1").unwrap().unwrap().body,
            "secret body"
        );
        // Writes after the rekey use the new key too.
        store
            .put_message(&message("m2", "conv-a", "after rekey", 200))
            .unwrap();
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([22u8; 32])).unwrap();
        assert_eq!(
            reopened.get_message("m2").unwrap().unwrap().body,
            "after rekey"
        );
        assert_eq!(
            reopened.get_message("m1").unwrap().unwrap().body,
            "secret body"
        );
        drop(reopened);
        // Audit C5/H5: the old key is rejected at open by the header
        // canary, not discovered later on read.
        assert!(Store::open(&path, zeroize::Zeroizing::new([11u8; 32])).is_err());
    }

    #[test]
    fn rekey_to_the_same_key_is_a_noop() {
        let (_dir, path) = temp_db("rekey-noop");
        let store = Store::open(&path, zeroize::Zeroizing::new([11u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "unchanged", 100))
            .unwrap();
        store.rekey(zeroize::Zeroizing::new([11u8; 32])).unwrap();
        assert_eq!(store.get_message("m1").unwrap().unwrap().body, "unchanged");
    }

    /// Streaming rekey walks key batches, so it must cross
    /// batch boundaries without skipping or double-processing
    /// a record, and the word/trigram/typo indexes rebuilt
    /// during the stream must answer under the new key.
    #[test]
    fn rekey_streams_across_key_batches_and_rebuilds_indexes() {
        let (_dir, path) = temp_db("rekey-stream");
        let store = Store::open(&path, zeroize::Zeroizing::new([31u8; 32])).unwrap();
        // More than two full key batches in the messages
        // table, plus rows in other value tables.
        let count = STREAM_BATCH_KEYS * 2 + 17;
        for i in 0..count {
            store
                .put_message(&message(
                    &format!("m{i:04}"),
                    "conv-a",
                    &format!("streaming zebra body {i}"),
                    i as u64,
                ))
                .unwrap();
        }
        store.put_app_state("known_peers", &"peer-blob").unwrap();
        store.rekey(zeroize::Zeroizing::new([32u8; 32])).unwrap();
        assert_eq!(store.list_messages().unwrap().len(), count);
        assert_eq!(
            store.get_message("m0000").unwrap().unwrap().body,
            "streaming zebra body 0"
        );
        let last = format!("m{:04}", count - 1);
        assert_eq!(
            store.get_message(&last).unwrap().unwrap().body,
            format!("streaming zebra body {}", count - 1)
        );
        // Word index (exact) and trigram index (substring)
        // were rebuilt under the new subkeys mid-stream.
        assert_eq!(store.search_messages("zebra").unwrap().len(), count);
        assert_eq!(
            store
                .search_messages_paged("ebr", 0, count + 10)
                .unwrap()
                .len(),
            count
        );
        assert_eq!(
            store
                .get_app_state::<String>("known_peers")
                .unwrap()
                .as_deref(),
            Some("peer-blob")
        );
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([32u8; 32])).unwrap();
        assert_eq!(reopened.list_messages().unwrap().len(), count);
        assert_eq!(reopened.search_messages("zebra").unwrap().len(), count);
        // The one-time index migrations stream the same
        // way: drop the v3 marker and the word index, and
        // the next open rebuilds both across key batches.
        {
            let txn = reopened.db.begin_write().unwrap();
            {
                let mut header = txn.open_table(STORE_HEADER).unwrap();
                header.remove(WORD_INDEX_V3_KEY).unwrap();
                let mut word = txn.open_table(WORD_INDEX).unwrap();
                word.retain(|_, _| false).unwrap();
            }
            txn.commit().unwrap();
        }
        drop(reopened);
        let rebuilt = Store::open(&path, zeroize::Zeroizing::new([32u8; 32])).unwrap();
        assert_eq!(rebuilt.search_messages("zebra").unwrap().len(), count);
        drop(rebuilt);
        assert!(Store::open(&path, zeroize::Zeroizing::new([31u8; 32])).is_err());
    }

    /// A record that fails to decrypt part-way through the
    /// stream must roll the whole rekey back: records
    /// already rewritten in the transaction, the cleared
    /// indexes and the header all return to the old key,
    /// and the in-memory key never swaps.
    #[test]
    fn rekey_failure_rolls_back_whole_store() {
        let (_dir, path) = temp_db("rekey-rollback");
        let store = Store::open(&path, zeroize::Zeroizing::new([41u8; 32])).unwrap();
        for i in 0..(STREAM_BATCH_KEYS + 5) {
            store
                .put_message(&message(
                    &format!("m{i:04}"),
                    "conv-a",
                    "rollback zebra body",
                    i as u64,
                ))
                .unwrap();
        }
        // Corrupt ciphertext under a key that sorts after
        // every real message, so the failure lands only
        // after earlier batches were rewritten and the
        // indexes cleared inside the transaction.
        {
            let txn = store.db.begin_write().unwrap();
            {
                let mut t = txn.open_table(MESSAGES).unwrap();
                t.insert("zz-corrupt", b"not a ciphertext".as_slice())
                    .unwrap();
            }
            txn.commit().unwrap();
        }
        assert!(store.rekey(zeroize::Zeroizing::new([42u8; 32])).is_err());
        // In-memory key unchanged, earlier records readable,
        // search indexes intact.
        assert_eq!(
            store.get_message("m0000").unwrap().unwrap().body,
            "rollback zebra body"
        );
        assert_eq!(
            store.search_messages("zebra").unwrap().len(),
            STREAM_BATCH_KEYS + 5
        );
        drop(store);
        // Header still seals the old key; the new key does
        // not open the store.
        let reopened = Store::open(&path, zeroize::Zeroizing::new([41u8; 32])).unwrap();
        assert_eq!(
            reopened.get_message("m0000").unwrap().unwrap().body,
            "rollback zebra body"
        );
        drop(reopened);
        assert!(Store::open(&path, zeroize::Zeroizing::new([42u8; 32])).is_err());
    }

    /// Audit C5: passphrase stores use Argon2id with a per-database
    /// random salt; wrong passphrase is rejected at open.
    #[test]
    fn passphrase_store_round_trip_and_wrong_passphrase() {
        let (_dir, path) = temp_db("passphrase");
        let store = Store::open_with_passphrase(&path, "correct horse battery").unwrap();
        store
            .put_message(&message("m1", "conv-a", "secret body", 100))
            .unwrap();
        drop(store);
        assert!(Store::open_with_passphrase(&path, "wrong passphrase").is_err());
        let reopened = Store::open_with_passphrase(&path, "correct horse battery").unwrap();
        assert_eq!(
            reopened.get_message("m1").unwrap().unwrap().body,
            "secret body"
        );
        drop(reopened);
        // Same passphrase on a fresh database: different random salt,
        // so a different derived key and header.
        let (_dir2, path2) = temp_db("passphrase-2");
        let store2 = Store::open_with_passphrase(&path2, "correct horse battery").unwrap();
        let header1 = Store::open_unverified(&path, &Zeroizing::new([0u8; 32]))
            .unwrap()
            .read_header()
            .unwrap()
            .unwrap();
        let header2 = store2.read_header().unwrap().unwrap();
        assert_ne!(header1.salt, header2.salt);
        assert_eq!(header1.mode, HEADER_MODE_PASSPHRASE);
        assert!(header1.m_kib >= 19_456 && header1.t >= 2);
    }

    /// Audit C5: a legacy headerless database keyed by the old
    /// fixed-salt HKDF derivation migrates to Argon2id on first
    /// passphrase open, keeping its records.
    #[test]
    fn legacy_hkdf_passphrase_store_migrates() {
        let (_dir, path) = temp_db("legacy-passphrase");
        let legacy_key = derive_key(b"hunter2-hunter2", b"aether store", b"aether store key v1");
        let legacy = Store::open_unverified(&path, &legacy_key).unwrap();
        legacy
            .put_message(&message("m1", "conv-a", "old secret", 100))
            .unwrap();
        drop(legacy);
        // Wrong passphrase does not migrate or open it.
        assert!(Store::open_with_passphrase(&path, "not the passphrase").is_err());
        let migrated = Store::open_with_passphrase(&path, "hunter2-hunter2").unwrap();
        assert_eq!(
            migrated.get_message("m1").unwrap().unwrap().body,
            "old secret"
        );
        // The old HKDF key no longer opens the migrated store.
        drop(migrated);
        assert!(
            Store::open(
                &path,
                derive_key(b"hunter2-hunter2", b"aether store", b"aether store key v1")
            )
            .is_err()
        );
        let reopened = Store::open_with_passphrase(&path, "hunter2-hunter2").unwrap();
        assert_eq!(
            reopened.get_message("m1").unwrap().unwrap().body,
            "old secret"
        );
    }

    /// Audit C5/H5: explicit-key stores reject wrong keys and
    /// passphrase opens at open time.
    #[test]
    fn explicit_store_rejects_wrong_key_and_passphrase_open() {
        let (_dir, path) = temp_db("explicit");
        let store = Store::open(&path, zeroize::Zeroizing::new([9u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "body", 100))
            .unwrap();
        drop(store);
        assert!(Store::open(&path, zeroize::Zeroizing::new([8u8; 32])).is_err());
        assert!(Store::open_with_passphrase(&path, "any passphrase").is_err());
        assert!(Store::open(&path, zeroize::Zeroizing::new([9u8; 32])).is_ok());
    }

    #[test]
    fn list_messages_for_uses_conversation_index() {
        let (_dir, path) = temp_db("conv-index");
        let store = Store::open(&path, zeroize::Zeroizing::new([1u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "first", 300))
            .unwrap();
        store
            .put_message(&message("m2", "conv-b", "other chat", 100))
            .unwrap();
        store
            .put_message(&message("m3", "conv-a", "second", 100))
            .unwrap();
        store
            .put_message(&message("m4", "conv-a", "third", 200))
            .unwrap();
        let found = store.list_messages_for("conv-a").unwrap();
        let ids: Vec<&str> = found.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["m3", "m4", "m1"]);
        assert_eq!(store.list_messages_for("conv-empty").unwrap().len(), 0);
        // Last-message lookup: newest by send time in this
        // conversation only, none for an empty one.
        assert_eq!(store.last_message_for("conv-a").unwrap().unwrap().id, "m1");
        assert_eq!(store.last_message_for("conv-b").unwrap().unwrap().id, "m2");
        assert!(store.last_message_for("conv-empty").unwrap().is_none());
    }

    #[test]
    fn get_conversation_reads_one_record_among_large_rosters() {
        let (_dir, path) = temp_db("get-conversation");
        let store = Store::open(&path, zeroize::Zeroizing::new([4u8; 32])).unwrap();
        let conversation = |id: &str, members: Vec<String>| ConversationRecord {
            id: id.to_string(),
            kind: "group".to_string(),
            title: id.to_string(),
            members,
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
            folder: None,
            archived: false,
            disappearing_timer_secs: None,
            is_saved_messages: false,
            pinned_message_ids: Vec::new(),
        };
        // A 10k-member roster beside the target: the lookup
        // must return exactly the target record (and `None`
        // for an unknown id), never a neighbour's roster.
        let big: Vec<String> = (0..10_000).map(|i| format!("member-{i}")).collect();
        store
            .put_conversation(&conversation("conv-big", big))
            .unwrap();
        store
            .put_conversation(&conversation("conv-small", vec!["peer-a".to_string()]))
            .unwrap();
        let found = store.get_conversation("conv-small").unwrap().unwrap();
        assert_eq!(found.members, vec!["peer-a".to_string()]);
        assert_eq!(
            store
                .get_conversation("conv-big")
                .unwrap()
                .unwrap()
                .members
                .len(),
            10_000
        );
        assert!(store.get_conversation("conv-missing").unwrap().is_none());
    }

    #[test]
    fn search_messages_uses_word_index() {
        let (_dir, path) = temp_db("word-index");
        let store = Store::open(&path, zeroize::Zeroizing::new([2u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "Hello, brave new World!", 1))
            .unwrap();
        store
            .put_message(&message("m2", "conv-a", "hello again", 2))
            .unwrap();
        store
            .put_message(&message("m3", "conv-a", "something else entirely", 3))
            .unwrap();
        // Case-insensitive, punctuation-tolerant single word.
        let hits = store.search_messages("HELLO").unwrap();
        assert_eq!(hits.len(), 2);
        // Multi-word query intersects.
        let hits = store.search_messages("hello world").unwrap();
        assert_eq!(
            hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m1"]
        );
        // No match, and empty query.
        assert_eq!(store.search_messages("missing").unwrap().len(), 0);
        assert_eq!(store.search_messages("   ").unwrap().len(), 0);
        // Updating a message re-indexes its words.
        let updated = message("m1", "conv-a", "completely different", 1);
        store.put_message(&updated).unwrap();
        assert_eq!(store.search_messages("hello world").unwrap().len(), 0);
        assert_eq!(store.search_messages("different").unwrap().len(), 1);
    }

    #[test]
    fn search_conversation_ids_and_bengali_whole_words() {
        let (_dir, path) = temp_db("conv-search");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "আমি কাল স্কুলে যাব", 1))
            .unwrap();
        store
            .put_message(&message("m2", "conv-b", "স্কুলে ছুটি আজ", 2))
            .unwrap();
        store
            .put_message(&message("m3", "conv-c", "বাজারে যাব", 3))
            .unwrap();
        // Bengali whole word: combining marks stay inside the
        // token, so the word index finds it (v1 tokenisation
        // shredded it and never matched).
        let hits = store.search_messages("স্কুলে").unwrap();
        assert_eq!(
            hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m1", "m2"]
        );
        // Conversation set from the index alone, AND semantics.
        let convs = store.search_conversation_ids("স্কুলে").unwrap();
        assert_eq!(
            convs,
            ["conv-a".to_string(), "conv-b".to_string()]
                .into_iter()
                .collect()
        );
        assert_eq!(
            store.search_conversation_ids("স্কুলে ছুটি").unwrap(),
            std::iter::once("conv-b".to_string()).collect()
        );
        assert_eq!(
            store.search_conversation_ids("missing").unwrap(),
            std::collections::HashSet::<String>::new()
        );
        assert_eq!(
            store.search_conversation_ids("   ").unwrap(),
            std::collections::HashSet::<String>::new()
        );
    }

    #[test]
    fn word_index_v3_rebuild_migrates_plain_hash_entries() {
        let (_dir, path) = temp_db("word-index-v2");
        {
            let store = Store::open(&path, zeroize::Zeroizing::new([8u8; 32])).unwrap();
            store
                .put_message(&message("m1", "conv-a", "আমি স্কুলে যাই", 1))
                .unwrap();
            // Simulate a v2 store: plain-hash entries, v2
            // marker present, no v3 marker. The plain entry
            // below is dictionary-reversible from the file
            // alone — exactly what v3 removes.
            let txn = store.db.begin_write().unwrap();
            {
                let mut t = txn.open_table(WORD_INDEX).unwrap();
                t.retain(|_, _| false).unwrap();
                let fragment = format!("{}:m1", aether_crypto::hash::blake3_hex("স্ক".as_bytes()));
                t.insert(fragment.as_str(), b"m1".as_slice()).unwrap();
            }
            {
                let mut t = txn.open_table(STORE_HEADER).unwrap();
                t.insert(WORD_INDEX_V2_KEY, b"1".as_slice()).unwrap();
                t.remove(WORD_INDEX_V3_KEY).unwrap();
            }
            txn.commit().unwrap();
            // Legacy state really is unsearchable by whole word.
            assert_eq!(store.search_messages("স্কুলে").unwrap().len(), 0);
        }
        // Reopen rebuilds once: whole word and conversation set
        // both answer, the plain hash of a known word appears
        // in neither index, and a second reopen is a no-op
        // that keeps answering.
        for _ in 0..2 {
            let store = Store::open(&path, zeroize::Zeroizing::new([8u8; 32])).unwrap();
            assert_eq!(store.search_messages("স্কুলে").unwrap().len(), 1);
            let plain = format!("{}:", aether_crypto::hash::blake3_hex("স্কুলে".as_bytes()));
            assert_eq!(
                store.index_keys_with_prefix(WORD_INDEX, &plain).unwrap(),
                Vec::<String>::new()
            );
            let plain_hash = plain.trim_end_matches(':');
            for table in [WORD_INDEX, TYPO_INDEX] {
                assert!(
                    store
                        .index_keys_with_prefix(table, "")
                        .unwrap()
                        .iter()
                        .all(|key| !key.contains(plain_hash)),
                    "plain word hash leaked into an index key"
                );
            }
            assert_eq!(
                store.search_conversation_ids("স্কুলে").unwrap(),
                std::iter::once("conv-a".to_string()).collect()
            );
        }
    }

    #[test]
    fn search_messages_paged_is_substring_case_insensitive() {
        let (_dir, path) = temp_db("search-paged");
        let store = Store::open(&path, zeroize::Zeroizing::new([5u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "Hello, brave new World!", 1))
            .unwrap();
        store
            .put_message(&message("m2", "conv-a", "hello again", 2))
            .unwrap();
        store
            .put_message(&message("m3", "conv-a", "something else entirely", 3))
            .unwrap();
        // Substring, not whole word: "ell" and "rav" both match m1.
        let hits = store.search_messages_paged("ELL", 0, 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(store.search_messages_paged("rav", 0, 10).unwrap().len(), 1);
        assert_eq!(
            store.search_messages_paged("hello", 0, 10).unwrap().len(),
            2
        );
        // Pagination: first page of 1, then the rest.
        let page0 = store.search_messages_paged("hello", 0, 1).unwrap();
        assert_eq!(page0.len(), 1);
        assert_eq!(page0[0].id, "m1");
        let page1 = store.search_messages_paged("hello", 1, 1).unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].id, "m2");
        assert_eq!(store.search_messages_paged("hello", 2, 1).unwrap().len(), 0);
        assert_eq!(store.search_messages_paged("hello", 0, 0).unwrap().len(), 0);
        // Empty query and no match.
        assert_eq!(store.search_messages_paged("   ", 0, 10).unwrap().len(), 0);
        assert_eq!(
            store.search_messages_paged("missing", 0, 10).unwrap().len(),
            0
        );
    }

    #[test]
    fn substring_search_trigram_index_matches_scan_semantics() {
        let (_dir, path) = temp_db("search-trigram");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "Hello receipt, world!", 1))
            .unwrap();
        store
            .put_message(&message("m2", "conv-a", "আমি কাল স্কুলে যাব", 2))
            .unwrap();
        // Holds every trigram of "abcd" ("abc", "bcd") in
        // different places but not the substring itself: the
        // index nominates it, verification must reject it.
        store
            .put_message(&message("m3", "conv-a", "abc bcd", 3))
            .unwrap();
        // Phrase substring across the space, case-insensitive.
        let hits = store.search_messages_paged("ECEIPT, WO", 0, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "m1");
        // Bengali substring over combining marks.
        let hits = store.search_messages_paged("স্কুল", 0, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "m2");
        // Trigram false positive filtered out.
        assert_eq!(store.search_messages_paged("abcd", 0, 10).unwrap().len(), 0);
        // 1–2 character needles have no trigram and still work
        // through the streaming-scan fallback.
        assert_eq!(store.search_messages_paged("স্", 0, 10).unwrap().len(), 1);
        assert_eq!(store.search_messages_paged("ab", 0, 10).unwrap().len(), 1);
        // Editing a message moves its trigram entries: the old
        // substring stops matching, the new one matches.
        store
            .put_message(&message("m1", "conv-a", "goodbye receipt", 1))
            .unwrap();
        assert_eq!(
            store.search_messages_paged("hello", 0, 10).unwrap().len(),
            0
        );
        assert_eq!(
            store.search_messages_paged("goodbye", 0, 10).unwrap().len(),
            1
        );
        // Deleting removes them.
        assert!(store.delete_message("m1").unwrap());
        assert_eq!(
            store.search_messages_paged("receipt", 0, 10).unwrap().len(),
            0
        );
        // The index keys are keyed hashes: the plain BLAKE3 of
        // a known trigram must not appear as a key prefix, or
        // the file alone would dictionary-reverse the bodies.
        let plain = format!("{}:", aether_crypto::hash::blake3_hex("স্কু".as_bytes()));
        assert_eq!(
            store.index_keys_with_prefix(TRIGRAM_INDEX, &plain).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn trigram_index_builds_on_open_for_legacy_store_and_survives_rekey() {
        let (_dir, path) = temp_db("search-trigram-legacy");
        {
            let store = Store::open(&path, zeroize::Zeroizing::new([9u8; 32])).unwrap();
            store
                .put_message(&message("m1", "conv-a", "zebra crossing ahead", 1))
                .unwrap();
            // Simulate a store written before the trigram
            // index: empty table, no marker.
            let txn = store.db.begin_write().unwrap();
            {
                let mut t = txn.open_table(TRIGRAM_INDEX).unwrap();
                t.retain(|_, _| false).unwrap();
            }
            {
                let mut t = txn.open_table(STORE_HEADER).unwrap();
                t.remove(TRIGRAM_INDEX_V1_KEY).unwrap();
            }
            txn.commit().unwrap();
            // Without the index the trigram path finds nothing
            // (this is the state the open-time build repairs).
            assert_eq!(
                store.search_messages_paged("zebra", 0, 10).unwrap().len(),
                0
            );
        }
        // Reopen builds the index once; a second reopen is a
        // no-op that keeps answering.
        for _ in 0..2 {
            let store = Store::open(&path, zeroize::Zeroizing::new([9u8; 32])).unwrap();
            assert_eq!(
                store.search_messages_paged("zebra", 0, 10).unwrap().len(),
                1
            );
        }
        // Rekey rebuilds the index under the new subkey:
        // substring search keeps working in the same session
        // and after reopening with the new key.
        {
            let store = Store::open(&path, zeroize::Zeroizing::new([9u8; 32])).unwrap();
            store.rekey(zeroize::Zeroizing::new([10u8; 32])).unwrap();
            assert_eq!(
                store.search_messages_paged("zebra", 0, 10).unwrap().len(),
                1
            );
        }
        let store = Store::open(&path, zeroize::Zeroizing::new([10u8; 32])).unwrap();
        assert_eq!(
            store.search_messages_paged("zebra", 0, 10).unwrap().len(),
            1
        );
    }

    #[test]
    fn typo_index_builds_on_open_for_legacy_store_and_survives_rekey() {
        let (_dir, path) = temp_db("search-typo-legacy");
        let typo_hits = |store: &Store| {
            store
                .smart_search_messages(
                    "lexon",
                    &crate::smart_search::SmartSearchOptions::default(),
                    1_800_000_000_000,
                )
                .unwrap()
                .len()
        };
        {
            let store = Store::open(&path, zeroize::Zeroizing::new([13u8; 32])).unwrap();
            store
                .put_message(&message("m1", "conv-a", "fresh lemon juice", 1))
                .unwrap();
            assert_eq!(typo_hits(&store), 1);
            // The index keys are keyed hashes: the plain
            // BLAKE3 of a known deletion variant ("lemn",
            // lemon minus o) must not appear as a key
            // prefix, or the file alone would
            // dictionary-reverse the vocabulary.
            let plain = format!("{}:", aether_crypto::hash::blake3_hex(b"lemn"));
            assert_eq!(
                store.index_keys_with_prefix(TYPO_INDEX, &plain).unwrap(),
                Vec::<String>::new()
            );
            // Simulate a store written before the typo
            // index: empty table, no marker.
            let txn = store.db.begin_write().unwrap();
            {
                let mut t = txn.open_table(TYPO_INDEX).unwrap();
                t.retain(|_, _| false).unwrap();
            }
            {
                let mut t = txn.open_table(STORE_HEADER).unwrap();
                t.remove(TYPO_INDEX_V1_KEY).unwrap();
            }
            txn.commit().unwrap();
            // Without the index the typo path finds nothing
            // (lexon shares no trigram with lemon; this is
            // the state the open-time build repairs).
            assert_eq!(typo_hits(&store), 0);
        }
        // Reopen builds the index once; a second reopen is a
        // no-op that keeps answering.
        for _ in 0..2 {
            let store = Store::open(&path, zeroize::Zeroizing::new([13u8; 32])).unwrap();
            assert_eq!(typo_hits(&store), 1);
        }
        // Rekey rebuilds the index under the new subkey:
        // typo search keeps working in the same session and
        // after reopening with the new key.
        {
            let store = Store::open(&path, zeroize::Zeroizing::new([13u8; 32])).unwrap();
            store.rekey(zeroize::Zeroizing::new([14u8; 32])).unwrap();
            assert_eq!(typo_hits(&store), 1);
        }
        let store = Store::open(&path, zeroize::Zeroizing::new([14u8; 32])).unwrap();
        assert_eq!(typo_hits(&store), 1);
    }

    #[test]
    fn list_messages_for_paged_pages_by_send_time() {
        let (_dir, path) = temp_db("conv-paged");
        let store = Store::open(&path, zeroize::Zeroizing::new([6u8; 32])).unwrap();
        for (id, sent) in [("m1", 300u64), ("m2", 100), ("m3", 200), ("m4", 400)] {
            store
                .put_message(&message(id, "conv-a", "body", sent))
                .unwrap();
        }
        store
            .put_message(&message("m5", "conv-b", "other", 50))
            .unwrap();
        let page0 = store.list_messages_for_paged("conv-a", 0, 2).unwrap();
        assert_eq!(
            page0.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m2", "m3"]
        );
        let page1 = store.list_messages_for_paged("conv-a", 2, 2).unwrap();
        assert_eq!(
            page1.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m1", "m4"]
        );
        assert_eq!(
            store.list_messages_for_paged("conv-a", 4, 2).unwrap().len(),
            0
        );
        assert_eq!(
            store.list_messages_for_paged("conv-a", 0, 0).unwrap().len(),
            0
        );
        assert_eq!(
            store
                .list_messages_for_paged("conv-empty", 0, 10)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn list_messages_for_before_pages_newest_first() {
        let (_dir, path) = temp_db("conv-before");
        let store = Store::open(&path, zeroize::Zeroizing::new([6u8; 32])).unwrap();
        for (id, sent) in [("m1", 100u64), ("m2", 200), ("m3", 200), ("m4", 400)] {
            store
                .put_message(&message(id, "conv-a", "body", sent))
                .unwrap();
        }
        store
            .put_message(&message("m5", "conv-b", "other", 500))
            .unwrap();
        let (page, has_more) = store.list_messages_for_before("conv-a", None, 2).unwrap();
        assert_eq!(
            page.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m3", "m4"]
        );
        assert!(has_more);
        // Cursor at the page's oldest (same-millis tie broken by id).
        let (older, has_more) = store
            .list_messages_for_before("conv-a", Some((200, "m3")), 2)
            .unwrap();
        assert_eq!(
            older.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m1", "m2"]
        );
        assert!(!has_more);
        let (empty, has_more) = store
            .list_messages_for_before("conv-a", Some((100, "m1")), 2)
            .unwrap();
        assert!(empty.is_empty() && !has_more);
        assert_eq!(
            store
                .list_messages_for_before("conv-a", None, 0)
                .unwrap()
                .0
                .len(),
            0
        );
    }

    #[test]
    fn update_message_status_receipt_transitions() {
        let (_dir, path) = temp_db("receipt-status");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_message(&message("m1", "conv-a", "hello", 1))
            .unwrap();
        // sent -> delivered -> read, each transition persisted.
        assert!(store.update_message_status("m1", "delivered").unwrap());
        assert_eq!(
            store.get_message("m1").unwrap().unwrap().status,
            "delivered"
        );
        assert!(store.update_message_status("m1", "read").unwrap());
        assert_eq!(store.get_message("m1").unwrap().unwrap().status, "read");
        // Unknown message and unknown status are refused, not invented.
        assert!(!store.update_message_status("nope", "read").unwrap());
        assert!(!store.update_message_status("m1", "smoke-signal").unwrap());
        assert_eq!(store.get_message("m1").unwrap().unwrap().status, "read");
    }

    #[test]
    fn delivery_status_never_regresses_on_late_updates() {
        let (_dir, path) = temp_db("status-no-regression");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let mut record = message("m1", "conv-a", "hello", 1);
        record.status = "queued".into();
        store.put_message(&record).unwrap();
        for status in ["failed", "queued", "sent"] {
            assert!(store.update_message_status("m1", status).unwrap());
            assert_eq!(store.get_message("m1").unwrap().unwrap().status, status);
        }
        for (next, expected) in [
            ("queued", "sent"),
            ("failed", "sent"),
            ("delivered", "delivered"),
            ("sent", "delivered"),
            ("read", "read"),
            ("delivered", "read"),
            ("failed", "read"),
        ] {
            assert!(store.update_message_status("m1", next).unwrap());
            assert_eq!(store.get_message("m1").unwrap().unwrap().status, expected);
        }
        assert!(store.delete_message("m1").unwrap());
        assert!(!store.update_message_status("m1", "sent").unwrap());
        assert!(store.get_message("m1").unwrap().is_none());
    }

    #[test]
    fn list_media_for_uses_media_index() {
        let (_dir, path) = temp_db("media-index");
        let store = Store::open(&path, zeroize::Zeroizing::new([3u8; 32])).unwrap();
        let media = MediaRecord {
            id: "media-1".into(),
            kind: "image".into(),
            file_name: Some("photo.jpg".into()),
            mime_type: Some("image/jpeg".into()),
            size_bytes: 10,
            blake3_hex: "ab".into(),
            local_path: None,
        };
        store.put_media(&media).unwrap();
        let mut with_media = message("m1", "conv-a", "photo", 1);
        with_media.media_id = Some("media-1".into());
        store.put_message(&with_media).unwrap();
        store
            .put_message(&message("m2", "conv-b", "no media", 2))
            .unwrap();
        let found = store.list_media_for("conv-a").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "media-1");
        assert_eq!(store.list_media_for("conv-b").unwrap().len(), 0);
        // Same media referenced by a second message in the
        // conversation: deleting one message must not drop
        // the other's gallery entry, and listing dedupes.
        let mut second = message("m3", "conv-a", "photo again", 3);
        second.media_id = Some("media-1".into());
        store.put_message(&second).unwrap();
        assert_eq!(store.list_media_for("conv-a").unwrap().len(), 1);
        assert!(store.delete_message("m1").unwrap());
        assert_eq!(store.list_media_for("conv-a").unwrap().len(), 1);
        assert!(store.delete_message("m3").unwrap());
        assert_eq!(store.list_media_for("conv-a").unwrap().len(), 0);
    }

    #[test]
    fn reactions_round_trip() {
        let (_dir, path) = temp_db("reactions");
        let store = Store::open(&path, zeroize::Zeroizing::new([4u8; 32])).unwrap();
        let r1 = ReactionRecord {
            message_id: "m1".into(),
            peer_id: "peer-a".into(),
            emoji: "👍".into(),
            created_millis: 5,
        };
        let r2 = ReactionRecord {
            message_id: "m1".into(),
            peer_id: "peer-b".into(),
            emoji: "❤️".into(),
            created_millis: 3,
        };
        store.put_reaction(&r1).unwrap();
        store.put_reaction(&r2).unwrap();
        store
            .put_reaction(&ReactionRecord {
                message_id: "m2".into(),
                peer_id: "peer-a".into(),
                emoji: "👍".into(),
                created_millis: 1,
            })
            .unwrap();
        let found = store.get_reactions_for("m1").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].peer_id, "peer-b"); // oldest first
        assert_eq!(store.list_reactions().unwrap().len(), 3);
        store.remove_reaction("m1", "peer-a", "👍").unwrap();
        let found = store.get_reactions_for("m1").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].peer_id, "peer-b");
        assert_eq!(store.get_reactions_for("nope").unwrap().len(), 0);
    }

    fn pending_reaction(message_id: &str, emoji: &str, added: bool) -> PendingReactionRecord {
        PendingReactionRecord {
            message_id: message_id.into(),
            conversation_id: "conv-a".into(),
            peer_id: "peer-b".into(),
            emoji: emoji.into(),
            added,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: 10,
            last_error: None,
        }
    }

    #[test]
    fn undelivered_reaction_ids_are_page_scoped() {
        let (_dir, path) = temp_db("undelivered-reactions");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        // m1: one failed attempt (marked). m2: queued only,
        // no attempt yet (not marked). m3: failed but not on
        // the displayed page (not returned).
        let mut failed = pending_reaction("m1", "❤️", true);
        failed.attempts = 1;
        store.put_pending_reaction(&failed).unwrap();
        store
            .put_pending_reaction(&pending_reaction("m2", "👍", true))
            .unwrap();
        let mut off_page = pending_reaction("m3", "👍", true);
        off_page.attempts = 3;
        store.put_pending_reaction(&off_page).unwrap();
        assert_eq!(
            store
                .undelivered_reaction_message_ids(["m1", "m2", "m1"])
                .unwrap(),
            vec!["m1".to_string()]
        );
        assert_eq!(
            store.undelivered_reaction_message_ids(["m2"]).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn pending_reactions_supersede_per_message_peer_and_emoji() {
        let (_dir, path) = temp_db("pending-reactions");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        // Toggling the same reaction twice supersedes the row: the
        // `added` flag flips instead of queueing a second delivery.
        store
            .put_pending_reaction(&pending_reaction("m1", "❤️", true))
            .unwrap();
        let mut removed = pending_reaction("m1", "❤️", false);
        removed.attempts = 2;
        removed.last_error = Some("dial failed".into());
        store.put_pending_reaction(&removed).unwrap();
        // A different emoji on the same message is a separate row.
        store
            .put_pending_reaction(&pending_reaction("m1", "👍", true))
            .unwrap();
        let all = store.list_pending_reactions().unwrap();
        assert_eq!(all.len(), 2);
        let current = store
            .get_pending_reaction("m1", "peer-b", "❤️")
            .unwrap()
            .unwrap();
        assert!(!current.added);
        assert_eq!(current.attempts, 2);
        assert_eq!(current.last_error.as_deref(), Some("dial failed"));
        // Pending rows are encrypted at rest like every value.
        drop(store);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"dial failed"));
        let reopened = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        assert_eq!(reopened.list_pending_reactions().unwrap().len(), 2);
        reopened
            .remove_pending_reaction("m1", "peer-b", "❤️")
            .unwrap();
        assert_eq!(reopened.list_pending_reactions().unwrap().len(), 1);
        assert!(
            reopened
                .get_pending_reaction("m1", "peer-b", "❤️")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pending_reactions_are_per_member_for_group_fan_out() {
        let (_dir, path) = temp_db("pending-reactions-members");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        // The same reaction on the same message, owed to three
        // group members: three independent rows, none superseding
        // another however the toggles interleave.
        for peer in ["peer-b", "peer-c", "peer-d"] {
            let mut record = pending_reaction("m1", "❤️", true);
            record.peer_id = peer.into();
            store.put_pending_reaction(&record).unwrap();
        }
        assert_eq!(store.list_pending_reactions().unwrap().len(), 3);
        // One member's delivery landing (or flipping) leaves the
        // other members' rows exactly as they were.
        assert!(
            store
                .remove_pending_reaction_if_matches("m1", "peer-c", "❤️", true)
                .unwrap()
        );
        assert_eq!(store.list_pending_reactions().unwrap().len(), 2);
        let mut flipped = pending_reaction("m1", "❤️", false);
        flipped.peer_id = "peer-b".into();
        store.put_pending_reaction(&flipped).unwrap();
        // A stale in-flight send of the old state must not remove
        // the flipped row.
        assert!(
            !store
                .remove_pending_reaction_if_matches("m1", "peer-b", "❤️", true)
                .unwrap()
        );
        let current = store
            .get_pending_reaction("m1", "peer-b", "❤️")
            .unwrap()
            .unwrap();
        assert!(!current.added);
        let untouched = store
            .get_pending_reaction("m1", "peer-d", "❤️")
            .unwrap()
            .unwrap();
        assert!(untouched.added);
    }

    #[test]
    fn legacy_pending_reaction_rows_migrate_to_per_member_key() {
        let (_dir, path) = temp_db("pending-reactions-legacy");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        // A row as an older build wrote it: keyed by
        // (message, emoji) only, peer inside the record.
        let legacy = pending_reaction("m1", "❤️", true);
        store
            .put(
                PENDING_REACTIONS,
                &Store::legacy_pending_reaction_key("m1", "❤️"),
                &legacy,
            )
            .unwrap();
        // Before migration the accessors honour it for its own
        // peer only — never as another member's delivery.
        assert_eq!(
            store
                .get_pending_reaction("m1", "peer-b", "❤️")
                .unwrap()
                .unwrap()
                .peer_id,
            "peer-b"
        );
        assert!(
            store
                .get_pending_reaction("m1", "peer-c", "❤️")
                .unwrap()
                .is_none()
        );
        assert_eq!(store.list_pending_reactions().unwrap().len(), 1);
        // Reopening migrates it to the per-member key; the record
        // survives unchanged and a second member's row now
        // coexists with it. Drop the marker first: a store an
        // older build wrote never had one, and with it present
        // the migration is (by design) a no-op header read.
        {
            let txn = store.db.begin_write().unwrap();
            {
                let mut header = txn.open_table(STORE_HEADER).unwrap();
                header.remove(PENDING_REACTION_KEYS_V1_KEY).unwrap();
            }
            txn.commit().unwrap();
        }
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let migrated = reopened
            .get_pending_reaction("m1", "peer-b", "❤️")
            .unwrap()
            .unwrap();
        assert_eq!(migrated, legacy);
        let mut other = pending_reaction("m1", "❤️", true);
        other.peer_id = "peer-c".into();
        reopened.put_pending_reaction(&other).unwrap();
        assert_eq!(reopened.list_pending_reactions().unwrap().len(), 2);
        // Migration is idempotent across another reopen.
        drop(reopened);
        let again = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        assert_eq!(again.list_pending_reactions().unwrap().len(), 2);
    }

    #[test]
    fn pending_reactions_survive_rekey() {
        let (_dir, path) = temp_db("pending-reactions-rekey");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_pending_reaction(&pending_reaction("m1", "❤️", true))
            .unwrap();
        store.rekey(zeroize::Zeroizing::new([8u8; 32])).unwrap();
        assert_eq!(store.list_pending_reactions().unwrap().len(), 1);
    }

    fn pending_group_delivery(
        group_id: &str,
        message_id: &str,
        member_id: &str,
    ) -> PendingGroupDeliveryRecord {
        PendingGroupDeliveryRecord {
            group_id: group_id.into(),
            message_id: message_id.into(),
            member_id: member_id.into(),
            text: "hello group".into(),
            comment_on: None,
            attempts: 0,
            next_retry_millis: 0,
            created_millis: 10,
            last_error: None,
        }
    }

    #[test]
    fn pending_group_deliveries_round_trip_per_member() {
        let (_dir, path) = temp_db("pending-group");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store
            .put_pending_group_delivery(&pending_group_delivery("g1", "m1", "peer-b"))
            .unwrap();
        store
            .put_pending_group_delivery(&pending_group_delivery("g1", "m1", "peer-c"))
            .unwrap();
        // Same member, different message: a separate row.
        store
            .put_pending_group_delivery(&pending_group_delivery("g1", "m2", "peer-b"))
            .unwrap();
        let all = store.list_pending_group_deliveries().unwrap();
        assert_eq!(all.len(), 3);
        store
            .remove_pending_group_delivery("g1", "m1", "peer-b")
            .unwrap();
        assert_eq!(store.list_pending_group_deliveries().unwrap().len(), 2);
        // The plaintext is encrypted at rest.
        drop(store);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"hello group"));
    }

    fn scheduled(id: &str, send_at: u64) -> ScheduledMessageRecord {
        ScheduledMessageRecord {
            id: id.into(),
            conversation_id: "conv-a".into(),
            kind: "text".into(),
            body: "later hello".into(),
            media_id: None,
            reply_to: None,
            send_at_millis: send_at,
            created_millis: 10,
            status: "pending".into(),
            last_error: None,
        }
    }

    #[test]
    fn scheduled_messages_round_trip_in_send_order() {
        let (_dir, path) = temp_db("scheduled");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store.put_scheduled_message(&scheduled("s2", 300)).unwrap();
        store.put_scheduled_message(&scheduled("s1", 100)).unwrap();
        store.put_scheduled_message(&scheduled("s3", 200)).unwrap();
        let all = store.list_scheduled_messages().unwrap();
        assert_eq!(
            all.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["s1", "s3", "s2"]
        );
        assert_eq!(
            store.get_scheduled_message("s1").unwrap().unwrap().body,
            "later hello"
        );
        assert!(store.get_scheduled_message("nope").unwrap().is_none());
        // Updating a row replaces it; removing deletes it.
        let mut failed = scheduled("s1", 100);
        failed.status = "failed".into();
        failed.last_error = Some("dial failed".into());
        store.put_scheduled_message(&failed).unwrap();
        assert_eq!(
            store
                .get_scheduled_message("s1")
                .unwrap()
                .unwrap()
                .last_error
                .as_deref(),
            Some("dial failed")
        );
        store.remove_scheduled_message("s1").unwrap();
        assert_eq!(store.list_scheduled_messages().unwrap().len(), 2);
        // The plaintext body is encrypted at rest.
        drop(store);
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"later hello"));
    }

    #[test]
    fn scheduled_messages_and_drafts_survive_rekey() {
        let (_dir, path) = temp_db("scheduled-rekey");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        store.put_scheduled_message(&scheduled("s1", 100)).unwrap();
        store
            .put_draft(&DraftRecord {
                conversation_id: "conv-a".into(),
                body: "unsent".into(),
                updated_millis: 5,
            })
            .unwrap();
        store.rekey(zeroize::Zeroizing::new([8u8; 32])).unwrap();
        assert_eq!(store.list_scheduled_messages().unwrap().len(), 1);
        assert_eq!(store.get_draft("conv-a").unwrap().unwrap().body, "unsent");
    }

    #[test]
    fn drafts_are_one_row_per_conversation() {
        let (_dir, path) = temp_db("drafts");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        assert!(store.get_draft("conv-a").unwrap().is_none());
        store
            .put_draft(&DraftRecord {
                conversation_id: "conv-a".into(),
                body: "first".into(),
                updated_millis: 1,
            })
            .unwrap();
        // Saving again replaces the row instead of adding one.
        store
            .put_draft(&DraftRecord {
                conversation_id: "conv-a".into(),
                body: "second".into(),
                updated_millis: 2,
            })
            .unwrap();
        let draft = store.get_draft("conv-a").unwrap().unwrap();
        assert_eq!(draft.body, "second");
        assert_eq!(draft.updated_millis, 2);
        // Another conversation is a separate row.
        store
            .put_draft(&DraftRecord {
                conversation_id: "conv-b".into(),
                body: "other chat".into(),
                updated_millis: 3,
            })
            .unwrap();
        assert_eq!(
            store.get_draft("conv-b").unwrap().unwrap().body,
            "other chat"
        );
        store.remove_draft("conv-a").unwrap();
        assert!(store.get_draft("conv-a").unwrap().is_none());
        assert!(store.get_draft("conv-b").unwrap().is_some());
        // Removing a missing draft is a no-op.
        store.remove_draft("conv-a").unwrap();
    }

    #[test]
    fn delete_message_removes_row_and_indexes() {
        let (_dir, path) = temp_db("delete-message");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let msg = message("m-1", "c-1", "hello world", 1_000);
        store.put_message(&msg).unwrap();
        assert_eq!(store.list_messages_for("c-1").unwrap().len(), 1);
        assert_eq!(
            store.search_messages_paged("hello", 0, 10).unwrap().len(),
            1
        );
        assert!(store.delete_message("m-1").unwrap());
        assert!(store.get_message("m-1").unwrap().is_none());
        assert_eq!(store.list_messages_for("c-1").unwrap(), Vec::new());
        // The word index is gone too: the deleted message is no
        // longer searchable.
        assert_eq!(
            store.search_messages_paged("hello", 0, 10).unwrap(),
            Vec::new()
        );
        // Deleting again is a clean no-op.
        assert!(!store.delete_message("m-1").unwrap());
        assert!(!store.delete_message("never-there").unwrap());
    }

    #[test]
    fn group_records_round_trip() {
        let (_dir, path) = temp_db("group-records");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let group = GroupRecord {
            id: "g-1".into(),
            name: "Crew".into(),
            members: vec!["a".into(), "b".into()],
            admins: vec!["a".into()],
            owner_id: Some("a".into()),
            is_channel: false,
            created_millis: 10,
        };
        assert!(store.get_group_record("g-1").unwrap().is_none());
        store.put_group_record(&group).unwrap();
        assert_eq!(store.get_group_record("g-1").unwrap(), Some(group.clone()));
        // Update: owner transfer + channel conversion persist.
        let mut updated = group.clone();
        updated.owner_id = Some("b".into());
        updated.is_channel = true;
        store.put_group_record(&updated).unwrap();
        assert_eq!(store.get_group_record("g-1").unwrap(), Some(updated));
        assert_eq!(store.list_group_records().unwrap().len(), 1);
        store.delete_group_record("g-1").unwrap();
        assert!(store.get_group_record("g-1").unwrap().is_none());
        assert_eq!(store.list_group_records().unwrap(), Vec::new());
    }

    #[test]
    fn emoji_sets_round_trip() {
        use crate::records::EmojiSetRecord;
        let (_dir, path) = temp_db("emoji_sets");
        let store = Store::open(&path, zeroize::Zeroizing::new([42u8; 32])).unwrap();
        let set = EmojiSetRecord {
            set_id: "emoji-set-1-party".into(),
            name: "Party".into(),
            emoji: vec!["🔥".into(), "🎉".into()],
            builtin: false,
            created_millis: 5,
        };
        assert!(store.get_emoji_set("emoji-set-1-party").unwrap().is_none());
        store.put_emoji_set(&set).unwrap();
        assert_eq!(
            store.get_emoji_set("emoji-set-1-party").unwrap(),
            Some(set.clone())
        );
        assert_eq!(store.list_emoji_sets().unwrap().len(), 1);
        store.delete_emoji_set("emoji-set-1-party").unwrap();
        assert!(store.get_emoji_set("emoji-set-1-party").unwrap().is_none());
        assert_eq!(store.list_emoji_sets().unwrap(), Vec::new());
    }

    #[test]
    fn sticker_packs_round_trip() {
        let (_dir, path) = temp_db("sticker-packs");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let pack = StickerPackRecord {
            pack_id: "aether-classic".into(),
            name: "aether classic".into(),
            author: None,
            sticker_media_ids: vec!["m-1".into(), "m-2".into()],
            installed_millis: 5,
        };
        assert!(store.get_sticker_pack("aether-classic").unwrap().is_none());
        store.put_sticker_pack(&pack).unwrap();
        assert_eq!(
            store.get_sticker_pack("aether-classic").unwrap(),
            Some(pack.clone())
        );
        assert_eq!(store.list_sticker_packs().unwrap().len(), 1);
        store.delete_sticker_pack("aether-classic").unwrap();
        assert!(store.get_sticker_pack("aether-classic").unwrap().is_none());
        assert_eq!(store.list_sticker_packs().unwrap(), Vec::new());
    }

    #[test]
    fn media_by_hash_finds_received_sticker() {
        let (_dir, path) = temp_db("media-by-hash");
        let store = Store::open(&path, zeroize::Zeroizing::new([7u8; 32])).unwrap();
        let media = MediaRecord {
            id: "media-uuid-1".into(),
            kind: "sticker".into(),
            file_name: Some("smile.png".into()),
            mime_type: Some("image/png".into()),
            size_bytes: 42,
            blake3_hex: "aaaabbbb".into(),
            local_path: Some("/tmp/smile.png".into()),
        };
        store.put_media(&media).unwrap();
        // Found by content hash, not by its (unrelated) id.
        assert_eq!(
            store.get_media_by_hash("aaaabbbb").unwrap(),
            Some(media.clone())
        );
        assert!(store.get_media("aaaabbbb").unwrap().is_none());
        // An unknown hash finds nothing, never an error.
        assert!(store.get_media_by_hash("no-such-hash").unwrap().is_none());
        // A crafted hash containing ':' cannot prefix-match
        // this record's index entry.
        assert!(
            store
                .get_media_by_hash("aaaabbbb:media-uuid-1")
                .unwrap()
                .is_none()
        );
        // Re-storing under a new content hash retires the
        // old index entry in the same transaction.
        let mut moved = media.clone();
        moved.blake3_hex = "ccccdddd".into();
        store.put_media(&moved).unwrap();
        assert!(store.get_media_by_hash("aaaabbbb").unwrap().is_none());
        assert_eq!(store.get_media_by_hash("ccccdddd").unwrap(), Some(moved));
    }

    #[test]
    fn store_audit_fresh_app_state_concurrent_reads_and_import_overwrite() {
        let (_dir, path) = temp_db("store-audit");
        let store =
            std::sync::Arc::new(Store::open(&path, zeroize::Zeroizing::new([3u8; 32])).unwrap());
        // Fresh store: app_state reads answer None, not a
        // missing-table error (the table was absent from
        // init_tables).
        assert_eq!(store.get_app_state::<String>("known_peers").unwrap(), None);
        store
            .put_message(&message("m1", "conv-a", "zebra lemon", 1))
            .unwrap();
        // Parallel readers/writers under the shared key
        // guard: no deadlock, every write lands.
        let mut handles = Vec::new();
        for n in 0..4 {
            let store = std::sync::Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for i in 0..25 {
                    store
                        .put_message(&message(&format!("t{n}-{i}"), "conv-a", "parallel body", i))
                        .unwrap();
                    assert_eq!(store.search_messages("zebra").unwrap().len(), 1);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(store.list_messages_for("conv-a").unwrap().len(), 101);
        // Non-replace import overwriting a message/media
        // record removes the old index entries: the old
        // body and old media hash stop answering.
        let media = MediaRecord {
            id: "media-1".into(),
            kind: "photo".into(),
            file_name: None,
            mime_type: None,
            size_bytes: 1,
            blake3_hex: "oldhash".into(),
            local_path: None,
        };
        store.put_media(&media).unwrap();
        let mut tables: BTreeMap<String, Vec<(String, serde_json::Value)>> = BTreeMap::new();
        tables.insert(
            MESSAGES.name().to_string(),
            vec![(
                "m1".to_string(),
                serde_json::to_value(message("m1", "conv-a", "giraffe melon", 1)).unwrap(),
            )],
        );
        let mut new_media = media.clone();
        new_media.blake3_hex = "newhash".into();
        tables.insert(
            MEDIA.name().to_string(),
            vec![(
                "media-1".to_string(),
                serde_json::to_value(&new_media).unwrap(),
            )],
        );
        store.import_all_tables(&tables, false).unwrap();
        assert_eq!(store.search_messages("zebra").unwrap().len(), 0);
        assert_eq!(store.search_messages("giraffe").unwrap().len(), 1);
        assert!(store.get_media_by_hash("oldhash").unwrap().is_none());
        assert_eq!(store.get_media_by_hash("newhash").unwrap(), Some(new_media));
        // Rekey rebuilds the keyed word index: search keeps
        // working under the new key, same session and after
        // reopen.
        store.rekey(zeroize::Zeroizing::new([4u8; 32])).unwrap();
        assert_eq!(store.search_messages("giraffe").unwrap().len(), 1);
        drop(store);
        let reopened = Store::open(&path, zeroize::Zeroizing::new([4u8; 32])).unwrap();
        assert_eq!(reopened.search_messages("giraffe").unwrap().len(), 1);
    }

    /// On-disk compatibility across the redb 2.6.4 -> 5.0.1
    /// migration. redb 2.6 writes file format v2; redb 3+ (and
    /// therefore 5.0.1) reads format v3 only and rejects a v2 file
    /// with `UpgradeRequired(2)`. This test writes a real v2 store
    /// file with the legacy crate (dev-dependency only), proves
    /// `Store::open` rejects it cleanly without touching the data,
    /// runs the one-time `Database::upgrade()` under redb 2.6, and
    /// proves the upgraded file then opens through `Store` with the
    /// record intact. All tables here are `&str -> &[u8]`, so the
    /// redb 5.0 `Option<T>` encoding change cannot affect them.
    #[test]
    fn redb_v2_file_rejected_then_upgraded_file_opens() {
        let (_dir, path) = temp_db("redb-v2-compat");
        let key = [42u8; 32];
        let contact = ContactRecord {
            peer_id: "peer-fixture-1".into(),
            display_name: "Fixture Peer".into(),
            safety_number: Some("12345 67890".into()),
            verified: true,
            blocked: false,
            push_endpoint: None,
            created_millis: 1_700_000_000_000,
        };

        // Write the file exactly as the pre-migration build did:
        // sealed header + AEAD-encrypted contact, via redb 2.6.
        {
            const LEGACY_CONTACTS: redb_legacy::TableDefinition<&str, &[u8]> =
                redb_legacy::TableDefinition::new("contacts");
            const LEGACY_HEADER: redb_legacy::TableDefinition<&str, &[u8]> =
                redb_legacy::TableDefinition::new("store_header");
            let header =
                StoreHeader::sealed(HEADER_MODE_EXPLICIT, [0u8; HEADER_SALT_LEN], 0, 0, 0, &key)
                    .unwrap();
            let json = serde_json::to_vec(&contact).unwrap();
            let ciphertext = encrypt(&key, &json, b"contacts:peer-fixture-1").unwrap();
            let db = redb_legacy::Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut t = txn.open_table(LEGACY_HEADER).unwrap();
                t.insert(HEADER_KEY, header.encode().as_slice()).unwrap();
                let mut t = txn.open_table(LEGACY_CONTACTS).unwrap();
                t.insert(contact.peer_id.as_str(), ciphertext.as_slice())
                    .unwrap();
            }
            txn.commit().unwrap();
        }

        // Format v2 must be rejected with the explicit migration
        // error — never silently recreated over the data.
        match Store::open(&path, Zeroizing::new(key)) {
            Err(crate::StoreError::Invalid(message)) => {
                assert!(
                    message.contains("format v2"),
                    "unexpected message: {message}"
                );
            }
            Err(other) => panic!("expected Invalid upgrade error, got {other:?}"),
            Ok(_) => panic!("v2 store file must not open under redb 5"),
        }

        // The supported one-time migration, under redb 2.6.
        {
            let mut db = redb_legacy::Database::create(&path).unwrap();
            assert!(db.upgrade().unwrap(), "v2 -> v3 upgrade should apply");
        }

        // The upgraded (format v3) file opens through `Store` and
        // the pre-migration record reads back byte-for-byte.
        let store = Store::open(&path, Zeroizing::new(key)).unwrap();
        assert_eq!(store.get_contact("peer-fixture-1").unwrap(), Some(contact));
    }
}
