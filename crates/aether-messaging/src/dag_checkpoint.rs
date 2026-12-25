//! Signed DAG checkpoints, pruning eligibility, an incremental
//! projection cache, and per-peer sync budgets.
//!
//! Clean-room note: original design for this codebase, informed
//! only by the generic concept of checkpointing a replicated
//! commit graph. No code or wire format is taken from any other
//! project.
//!
//! # How this composes with `conversation_dag`
//!
//! `conversation_dag` owns commits and projection; this module
//! owns the *policy* layer around a checkpoint and deliberately
//! depends on nothing in it, so it can be wired in without a
//! dependency cycle:
//!
//! - [`CheckpointPayload`] is a standalone, hybrid-signed
//!   commitment to a projected state: the state snapshot hash,
//!   a hash of the ancestry heads it covers, the covered commit
//!   count, and the lamport the checkpoint commit itself will
//!   carry. Its `state_snapshot_hash` uses the same domain
//!   string as `conversation_dag::state_hash`
//!   (`"aether dag state v1"` over the canonical snapshot JSON),
//!   so a payload and a `DagEvent::Checkpoint` over the same
//!   state carry the identical hash string and can be checked
//!   against each other. The payload does not carry the
//!   snapshot itself; whoever adopts it must obtain the
//!   snapshot bytes and call
//!   [`CheckpointPayload::verify_snapshot`] before trusting it.
//! - [`pruning_eligibility`] decides, purely from commit
//!   metadata, which covered commits may be deleted locally.
//!   It never deletes anything and never trusts the payload's
//!   signature — verify first, then ask.
//! - [`ProjectionCache`] memoises projections keyed by commit
//!   id, with descendant invalidation when a commit's ancestry
//!   is replaced or revoked.
//! - [`PerPeerSyncBudgets`] bounds how much history one peer
//!   can make us send (or accept) per window, in bytes and in
//!   commits, so anti-entropy sync cannot be turned into an
//!   unbounded upload by a single requester.
//!
//! # Honest limits
//!
//! A checkpoint signature proves *who* committed to a state
//! hash, not that the state is the true projection of the
//! ancestry. A replica holding the ancestry must recompute the
//! projection and compare hashes (that is what
//! `verify_snapshot` is for); a pruned or cloning replica that
//! cannot recompute is trusting the signer, so callers must
//! additionally require the signer to be admin-like in the
//! snapshot before adopting it, exactly as
//! `conversation_dag` does for checkpoint commits. Pruning is
//! likewise local-only: it frees this device's storage and
//! makes concurrent commits parented on pruned ancestry
//! unverifiable here, which the DAG layer must reject rather
//! than guess at.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use serde::{Deserialize, Serialize};

/// Wire version of [`CheckpointPayload`].
pub const CHECKPOINT_VERSION: u64 = 1;
/// Most ancestry heads one checkpoint may name. A wider fork
/// is merged by ordinary commits first, then checkpointed.
pub const MAX_CHECKPOINT_HEADS: usize = 64;
/// Longest author peer id a checkpoint may name.
pub const MAX_CHECKPOINT_AUTHOR_LEN: usize = 128;
/// Default number of projections [`ProjectionCache`] holds.
pub const DEFAULT_PROJECTION_CACHE_CAPACITY: usize = 256;
/// Default sync-budget window, milliseconds.
pub const DEFAULT_SYNC_WINDOW_MILLIS: u64 = 60_000;
/// Default per-peer sync byte budget per window.
pub const DEFAULT_SYNC_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Default per-peer sync commit budget per window.
pub const DEFAULT_SYNC_MAX_COMMITS: u64 = 512;
/// Most peers [`PerPeerSyncBudgets`] tracks at once. Past the
/// cap, *new* peers are denied (fail closed) rather than an
/// active peer's accounting being evicted to make room.
pub const MAX_SYNC_BUDGET_PEERS: usize = 256;
/// Longest peer id a sync budget will track.
pub const MAX_SYNC_PEER_ID_LEN: usize = 128;

const CHECKPOINT_DOMAIN: &[u8] = b"aether dag checkpoint payload v1";
const HEADS_DOMAIN: &[u8] = b"aether dag ancestry heads v1";
/// Must stay byte-identical to the domain string in
/// `conversation_dag::state_hash`; see the module docs.
const STATE_DOMAIN: &[u8] = b"aether dag state v1";

/// Why a checkpoint payload was rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    /// Malformed shape: bad id, unsorted or duplicate heads,
    /// unknown version, unparseable signature, and the like.
    Malformed(&'static str),
    /// Signature does not verify under the author's key.
    BadSignature,
    /// Author id has no key in the caller's resolver. The
    /// payload never carries its own key, so it cannot
    /// self-certify.
    UnknownAuthor,
    /// Supplied snapshot bytes do not hash to the committed
    /// `state_snapshot_hash`.
    SnapshotHashMismatch,
    /// Supplied heads do not hash to the committed
    /// `ancestry_heads_hash`.
    HeadsHashMismatch,
}

impl std::fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed checkpoint: {why}"),
            Self::BadSignature => write!(f, "bad checkpoint signature"),
            Self::UnknownAuthor => write!(f, "unknown checkpoint author"),
            Self::SnapshotHashMismatch => {
                write!(f, "snapshot does not match checkpoint state hash")
            }
            Self::HeadsHashMismatch => {
                write!(f, "heads do not match checkpoint ancestry hash")
            }
        }
    }
}

impl std::error::Error for CheckpointError {}

/// Hash of a state snapshot: BLAKE3 over the state domain
/// string and the canonical snapshot bytes, hex. For a
/// `conversation_dag::DagState`, pass its canonical JSON
/// (`serde_json::to_vec(state)`) and the result equals
/// `conversation_dag::state_hash(state)`.
#[must_use]
pub fn state_snapshot_hash(snapshot_bytes: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STATE_DOMAIN);
    hasher.update(snapshot_bytes);
    hasher.finalize().to_hex().to_string()
}

/// Hash of an ancestry head set: BLAKE3 over the heads domain
/// string and each head id length-prefixed, in sorted order,
/// hex. Order- and duplicate-insensitive, so two peers naming
/// the same fork in different orders commit to the same hash.
#[must_use]
pub fn ancestry_heads_hash(heads: &[String]) -> String {
    let mut sorted: Vec<&str> = heads.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut hasher = blake3::Hasher::new();
    hasher.update(HEADS_DOMAIN);
    hasher.update(
        &u64::try_from(sorted.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for head in sorted {
        hasher.update(&u64::try_from(head.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(head.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Everything needed to sign a [`CheckpointPayload`], before
/// the signature exists. `heads` may be given in any order;
/// signing sorts and deduplicates them. `lamport` is the
/// lamport the checkpoint commit itself carries
/// (`max(head lamport) + 1` in DAG terms) and must be at
/// least 1, since a checkpoint always covers at least the
/// genesis commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointSpec {
    /// Genesis commit id of the conversation.
    pub conversation_id: String,
    /// Author peer id (resolved to a key by the verifier).
    pub author: String,
    /// Ancestry heads the snapshot projects.
    pub heads: Vec<String>,
    /// [`state_snapshot_hash`] of the projected state.
    pub state_snapshot_hash: String,
    /// Number of commits in the covered ancestry, heads
    /// included. Cross-checked by [`pruning_eligibility`].
    pub covered_count: u64,
    /// Lamport of the checkpoint commit itself.
    pub lamport: u64,
    /// Author wall clock, milliseconds. Display only; never
    /// used for ordering or validation.
    pub wall_millis: u64,
}

/// A signed commitment to a projected DAG state. See the
/// module docs for what the signature does and does not
/// prove.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckpointPayload {
    /// [`CHECKPOINT_VERSION`].
    pub version: u64,
    /// Genesis commit id of the conversation.
    pub conversation_id: String,
    /// Author peer id (resolved to a key by the verifier).
    pub author: String,
    /// Covered ancestry heads, sorted, deduplicated.
    pub heads: Vec<String>,
    /// [`ancestry_heads_hash`] of `heads`. Redundant with the
    /// list itself on purpose: a pruned replica can retain
    /// just this hash as its ancestry anchor and still check
    /// a later payload against it.
    pub ancestry_heads_hash: String,
    /// [`state_snapshot_hash`] of the projected state.
    pub state_snapshot_hash: String,
    /// Number of commits in the covered ancestry.
    pub covered_count: u64,
    /// Lamport of the checkpoint commit itself.
    pub lamport: u64,
    /// Author wall clock, milliseconds. Display only.
    pub wall_millis: u64,
    /// Hybrid signature over [`CheckpointPayload::signing_bytes`],
    /// hex.
    pub signature: String,
}

impl CheckpointPayload {
    /// Build and sign a payload with the author's keypair.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::Malformed`] if the spec is not a
    /// well-formed checkpoint (bad ids, no heads, zero
    /// lamport or covered count, oversize author). Nothing is
    /// signed in that case.
    pub fn sign(
        spec: CheckpointSpec,
        keypair: &HybridSigningKeypair,
    ) -> Result<Self, CheckpointError> {
        Self::sign_by(spec, &|bytes| keypair.sign(bytes))
    }

    /// Build and sign a payload via a closure, so the app can
    /// sign with its identity without the signing keypair ever
    /// leaving the crypto crate.
    ///
    /// # Errors
    ///
    /// As [`CheckpointPayload::sign`].
    pub fn sign_by(
        spec: CheckpointSpec,
        sign: &dyn Fn(&[u8]) -> HybridSignature,
    ) -> Result<Self, CheckpointError> {
        let mut heads = spec.heads;
        heads.sort();
        heads.dedup();
        let mut payload = Self {
            version: CHECKPOINT_VERSION,
            conversation_id: spec.conversation_id,
            author: spec.author,
            ancestry_heads_hash: ancestry_heads_hash(&heads),
            heads,
            state_snapshot_hash: spec.state_snapshot_hash,
            covered_count: spec.covered_count,
            lamport: spec.lamport,
            wall_millis: spec.wall_millis,
            signature: String::new(),
        };
        // Validate everything except the signature, which does
        // not exist yet, before asking the signer to commit.
        payload.validate_shape(false)?;
        let signature = sign(&payload.signing_bytes());
        payload.signature = to_hex(&signature.to_bytes());
        Ok(payload)
    }

    /// Canonical bytes that are hashed for the id and signed.
    /// Every field is length-prefixed so no field split can
    /// alias another payload.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_field(&mut out, CHECKPOINT_DOMAIN);
        push_u64(&mut out, self.version);
        push_field(&mut out, self.conversation_id.as_bytes());
        push_field(&mut out, self.author.as_bytes());
        push_u64(
            &mut out,
            u64::try_from(self.heads.len()).unwrap_or(u64::MAX),
        );
        for head in &self.heads {
            push_field(&mut out, head.as_bytes());
        }
        push_field(&mut out, self.ancestry_heads_hash.as_bytes());
        push_field(&mut out, self.state_snapshot_hash.as_bytes());
        push_u64(&mut out, self.covered_count);
        push_u64(&mut out, self.lamport);
        push_u64(&mut out, self.wall_millis);
        out
    }

    /// Content address of this payload (hex BLAKE3 of the
    /// signing bytes, signature excluded — the same convention
    /// as DAG commit ids).
    #[must_use]
    pub fn id(&self) -> String {
        blake3::hash(&self.signing_bytes()).to_hex().to_string()
    }

    /// Check the payload's shape, including that
    /// `ancestry_heads_hash` really is the hash of `heads` and
    /// the signature parses. Does not verify the signature.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::Malformed`] on any shape violation.
    pub fn validate(&self) -> Result<(), CheckpointError> {
        self.validate_shape(true)
    }

    fn validate_shape(&self, check_signature: bool) -> Result<(), CheckpointError> {
        if self.version != CHECKPOINT_VERSION {
            return Err(CheckpointError::Malformed("unknown checkpoint version"));
        }
        if !is_id(&self.conversation_id) {
            return Err(CheckpointError::Malformed("bad conversation id"));
        }
        if self.author.is_empty() || self.author.len() > MAX_CHECKPOINT_AUTHOR_LEN {
            return Err(CheckpointError::Malformed("bad author id"));
        }
        if self.heads.is_empty() || self.heads.len() > MAX_CHECKPOINT_HEADS {
            return Err(CheckpointError::Malformed("bad head count"));
        }
        if !self.heads.iter().all(|head| is_id(head)) {
            return Err(CheckpointError::Malformed("bad head id"));
        }
        if !self.heads.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(CheckpointError::Malformed(
                "heads not sorted and deduplicated",
            ));
        }
        if !is_id(&self.ancestry_heads_hash) || !is_id(&self.state_snapshot_hash) {
            return Err(CheckpointError::Malformed("bad hash field"));
        }
        if self.ancestry_heads_hash != ancestry_heads_hash(&self.heads) {
            return Err(CheckpointError::Malformed(
                "ancestry heads hash does not match heads",
            ));
        }
        if self.covered_count == 0 {
            return Err(CheckpointError::Malformed("checkpoint covers no commits"));
        }
        if self.lamport == 0 {
            return Err(CheckpointError::Malformed("checkpoint lamport is zero"));
        }
        if check_signature {
            let parsed = from_hex(&self.signature)
                .and_then(|bytes| HybridSignature::from_bytes(&bytes).ok());
            if parsed.is_none() {
                return Err(CheckpointError::Malformed("unparseable signature"));
            }
        }
        Ok(())
    }

    /// Verify shape and hybrid signature under an explicit
    /// key. The caller is responsible for having resolved
    /// that key for `author` from an identity it already
    /// trusts.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::Malformed`] or
    /// [`CheckpointError::BadSignature`].
    pub fn verify_with_key(&self, key: &HybridVerifyingKey) -> Result<(), CheckpointError> {
        self.validate()?;
        let signature = from_hex(&self.signature)
            .and_then(|bytes| HybridSignature::from_bytes(&bytes).ok())
            .ok_or(CheckpointError::Malformed("unparseable signature"))?;
        HybridSigningKeypair::verify(key, &self.signing_bytes(), &signature)
            .map_err(|_| CheckpointError::BadSignature)
    }

    /// Verify shape and hybrid signature, resolving the
    /// author's key through `resolve_key`.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::UnknownAuthor`] if the resolver has
    /// no key for the author, plus the errors of
    /// [`CheckpointPayload::verify_with_key`].
    pub fn verify(
        &self,
        resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> Result<(), CheckpointError> {
        // Shape first, so a malformed payload is reported as
        // malformed even if its author is also unknown.
        self.validate()?;
        let key = resolve_key(&self.author).ok_or(CheckpointError::UnknownAuthor)?;
        self.verify_with_key(&key)
    }

    /// Check that `snapshot_bytes` is the state this payload
    /// commits to. Call this on the exact bytes received (or
    /// recomputed) before adopting or pruning against the
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// [`CheckpointError::SnapshotHashMismatch`].
    pub fn verify_snapshot(&self, snapshot_bytes: &[u8]) -> Result<(), CheckpointError> {
        if state_snapshot_hash(snapshot_bytes) == self.state_snapshot_hash {
            Ok(())
        } else {
            Err(CheckpointError::SnapshotHashMismatch)
        }
    }

    /// Check that `heads` is the ancestry head set this
    /// payload commits to (order- and duplicate-insensitive).
    ///
    /// # Errors
    ///
    /// [`CheckpointError::HeadsHashMismatch`].
    pub fn verify_heads(&self, heads: &[String]) -> Result<(), CheckpointError> {
        if ancestry_heads_hash(heads) == self.ancestry_heads_hash {
            Ok(())
        } else {
            Err(CheckpointError::HeadsHashMismatch)
        }
    }
}

fn is_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    push_u64(out, u64::try_from(field.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(field);
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// The metadata [`pruning_eligibility`] needs about one
/// commit. Bodies and events are irrelevant to pruning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitMeta {
    /// Commit id (hex BLAKE3, as in `conversation_dag`).
    pub id: String,
    /// Parent commit ids. For an anchor retained by an
    /// earlier prune, pass an empty list: its pruned parents
    /// are already gone, and claiming them would (correctly,
    /// from this function's view) block as missing ancestry.
    pub parents: Vec<String>,
    /// The commit's lamport.
    pub lamport: u64,
}

/// How much covered history to keep when pruning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrunePolicy {
    /// Keep at least this many of the newest covered commits
    /// (by `(lamport, id)`), as anchors a concurrent fork can
    /// still be parented on and verified against.
    pub retain_recent_commits: usize,
    /// Also keep every covered commit whose lamport is within
    /// this distance below the checkpoint's lamport. `0`
    /// keeps only commits at the checkpoint lamport itself
    /// (in practice, none covered).
    pub retain_lamport_window: u64,
    /// Refuse to prune fewer than this many commits: tiny
    /// prunes churn storage and burn anchors for no gain.
    /// `0` allows any non-empty prune.
    pub min_prune_batch: usize,
}

impl Default for PrunePolicy {
    fn default() -> Self {
        Self {
            retain_recent_commits: 64,
            retain_lamport_window: 0,
            min_prune_batch: 1,
        }
    }
}

/// Why a prune was refused. A blocked plan prunes nothing:
/// eligibility is all-or-nothing, never a partial guess.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PruneBlock {
    /// The checkpoint payload itself is malformed.
    MalformedCheckpoint(&'static str),
    /// A checkpoint head is not among the known commits.
    MissingHead(String),
    /// A covered commit names a parent that is not known, so
    /// coverage cannot be proven. (Pass retained anchors with
    /// empty parents; see [`CommitMeta::parents`].)
    MissingAncestor(String),
    /// The covered ancestry contains a cycle.
    CyclicAncestry(String),
    /// The same commit id was supplied with conflicting
    /// parents or lamport.
    DuplicateConflict(String),
    /// The payload's `covered_count` disagrees with the
    /// ancestry actually present.
    CoveredCountMismatch {
        /// Count the payload claims.
        claimed: u64,
        /// Count found by walking the ancestry.
        found: u64,
    },
    /// Fewer commits are eligible than the policy's minimum
    /// batch.
    BelowMinBatch {
        /// Commits that would have been pruned.
        eligible: usize,
        /// The policy minimum.
        min: usize,
    },
}

/// The outcome of [`pruning_eligibility`]. `eligible` and
/// `retained` partition the known commit ids; `covered` is
/// the checkpoint's ancestry closure (empty when the plan
/// blocked before it could be computed).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrunePlan {
    /// Covered commits that may be deleted locally.
    pub eligible: BTreeSet<String>,
    /// Commits to keep: everything not covered, the
    /// checkpoint heads, current heads, and the policy's
    /// recent window. Retained covered commits become
    /// anchors — their pruned parents are cut, exactly like
    /// a shallow-clone boundary, and the caller must record
    /// them as roots so later commits parented on them still
    /// verify.
    pub retained: BTreeSet<String>,
    /// The checkpoint's full ancestry closure.
    pub covered: BTreeSet<String>,
    /// `Some` if pruning was refused; `eligible` is then
    /// empty and everything is retained.
    pub blocked: Option<PruneBlock>,
}

impl PrunePlan {
    /// Whether pruning was refused.
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.blocked.is_some()
    }

    fn blocked(
        known: &BTreeMap<String, CommitMeta>,
        covered: BTreeSet<String>,
        block: PruneBlock,
    ) -> Self {
        Self {
            eligible: BTreeSet::new(),
            retained: known.keys().cloned().collect(),
            covered,
            blocked: Some(block),
        }
    }
}

/// Decide which commits a verified checkpoint makes eligible
/// for local pruning.
///
/// The caller must have verified the payload's signature
/// ([`CheckpointPayload::verify`]) and snapshot
/// ([`CheckpointPayload::verify_snapshot`]) first; this
/// function checks only shape and ancestry arithmetic. A
/// commit is eligible only if it is in the checkpoint's
/// ancestry closure and is not retained by any of: being a
/// checkpoint head, being a current head, the policy's
/// recent-count window, or the policy's lamport window.
/// Commits outside the closure — concurrent forks, and
/// everything written after the checkpoint — are never
/// eligible, however old they look.
#[must_use]
#[expect(clippy::too_many_lines)]
pub fn pruning_eligibility(
    checkpoint: &CheckpointPayload,
    commits: &[CommitMeta],
    current_heads: &[String],
    policy: &PrunePolicy,
) -> PrunePlan {
    let mut known: BTreeMap<String, CommitMeta> = BTreeMap::new();
    for meta in commits {
        let mut parents = meta.parents.clone();
        parents.sort();
        parents.dedup();
        let normalised = CommitMeta {
            id: meta.id.clone(),
            parents,
            lamport: meta.lamport,
        };
        match known.get(&meta.id) {
            Some(existing) if *existing != normalised => {
                return PrunePlan::blocked(
                    &known,
                    BTreeSet::new(),
                    PruneBlock::DuplicateConflict(meta.id.clone()),
                );
            }
            Some(_) => {}
            None => {
                known.insert(meta.id.clone(), normalised);
            }
        }
    }
    if let Err(CheckpointError::Malformed(why)) = checkpoint.validate() {
        return PrunePlan::blocked(
            &known,
            BTreeSet::new(),
            PruneBlock::MalformedCheckpoint(why),
        );
    }
    for head in &checkpoint.heads {
        if !known.contains_key(head) {
            return PrunePlan::blocked(
                &known,
                BTreeSet::new(),
                PruneBlock::MissingHead(head.clone()),
            );
        }
    }
    // Ancestry closure of the checkpoint heads. A parent we
    // do not hold means coverage is unprovable: block rather
    // than prune on faith.
    let mut covered: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = checkpoint.heads.clone();
    while let Some(id) = stack.pop() {
        if !covered.insert(id.clone()) {
            continue;
        }
        // Present: heads were checked above and parents are
        // checked before being pushed.
        let Some(meta) = known.get(&id) else {
            return PrunePlan::blocked(&known, covered, PruneBlock::MissingAncestor(id));
        };
        for parent in &meta.parents {
            if !known.contains_key(parent) {
                return PrunePlan::blocked(
                    &known,
                    covered,
                    PruneBlock::MissingAncestor(parent.clone()),
                );
            }
            if !covered.contains(parent) {
                stack.push(parent.clone());
            }
        }
    }
    if let Some(cycle) = find_cycle(&known, &covered) {
        return PrunePlan::blocked(&known, covered, PruneBlock::CyclicAncestry(cycle));
    }
    let found = u64::try_from(covered.len()).unwrap_or(u64::MAX);
    if found != checkpoint.covered_count {
        return PrunePlan::blocked(
            &known,
            covered,
            PruneBlock::CoveredCountMismatch {
                claimed: checkpoint.covered_count,
                found,
            },
        );
    }
    let mut retained: BTreeSet<String> = known
        .keys()
        .filter(|id| !covered.contains(*id))
        .cloned()
        .collect();
    retained.extend(checkpoint.heads.iter().cloned());
    retained.extend(
        current_heads
            .iter()
            .filter(|head| known.contains_key(*head))
            .cloned(),
    );
    for id in &covered {
        if let Some(meta) = known.get(id)
            && meta.lamport.saturating_add(policy.retain_lamport_window) >= checkpoint.lamport
        {
            retained.insert(id.clone());
        }
    }
    if policy.retain_recent_commits > 0 {
        let mut by_recency: Vec<(u64, &String)> = covered
            .iter()
            .filter_map(|id| known.get(id).map(|meta| (meta.lamport, id)))
            .collect();
        by_recency.sort();
        for (_, id) in by_recency.iter().rev().take(policy.retain_recent_commits) {
            retained.insert((*id).clone());
        }
    }
    let eligible: BTreeSet<String> = covered.difference(&retained).cloned().collect();
    if eligible.len() < policy.min_prune_batch {
        return PrunePlan::blocked(
            &known,
            covered,
            PruneBlock::BelowMinBatch {
                eligible: eligible.len(),
                min: policy.min_prune_batch,
            },
        );
    }
    let retained: BTreeSet<String> = known
        .keys()
        .filter(|id| !eligible.contains(*id))
        .cloned()
        .collect();
    PrunePlan {
        eligible,
        retained,
        covered,
        blocked: None,
    }
}

/// Iterative DFS cycle check over the covered subgraph.
/// Returns one commit id on a cycle, if any.
fn find_cycle(known: &BTreeMap<String, CommitMeta>, covered: &BTreeSet<String>) -> Option<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: HashMap<&str, Mark> = HashMap::new();
    for start in covered {
        if marks.contains_key(start.as_str()) {
            continue;
        }
        // (id, parents-expanded?) — the second visit marks Done.
        let mut stack: Vec<(&str, bool)> = vec![(start.as_str(), false)];
        while let Some((id, expanded)) = stack.pop() {
            if expanded {
                marks.insert(id, Mark::Done);
                continue;
            }
            match marks.get(id) {
                Some(Mark::Done) => continue,
                Some(Mark::Visiting) => return Some(id.to_string()),
                None => {}
            }
            marks.insert(id, Mark::Visiting);
            stack.push((id, true));
            if let Some(meta) = known.get(id) {
                for parent in &meta.parents {
                    if covered.contains(parent) {
                        stack.push((parent.as_str(), false));
                    }
                }
            }
        }
    }
    None
}

/// Hit/miss accounting for a [`ProjectionCache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProjectionCacheStats {
    /// Lookups served from the cache.
    pub hits: u64,
    /// Lookups that computed (or recomputed) a projection.
    pub misses: u64,
    /// Entries dropped to stay within capacity.
    pub evictions: u64,
    /// Entries dropped by explicit invalidation, including
    /// cascaded descendants.
    pub invalidations: u64,
}

struct CacheEntry<V> {
    value: V,
    parents: Vec<String>,
    lamport: u64,
    last_access: u64,
}

/// Incremental projection cache keyed by commit id.
///
/// Projecting a conversation from genesis on every new commit
/// is quadratic; instead the caller caches the projection at
/// each head it computes and extends it. An entry records the
/// parents and lamport it was projected from, which is what
/// makes invalidation precise:
///
/// - [`ProjectionCache::invalidate`] drops a commit's
///   projection *and every cached descendant's*, since a
///   descendant projection embeds its ancestry. Siblings and
///   unrelated forks survive.
/// - Re-inserting a commit id with different parents or
///   lamport (a replaced or re-anchored commit) invalidates
///   its descendants the same way.
/// - Capacity eviction is least-recently-used and does *not*
///   cascade: a cached projection is a self-contained value,
///   so evicting a parent never corrupts a child's entry —
///   it only means the parent is recomputed if asked again.
///
/// A capacity of `0` disables storage: every lookup computes
/// and nothing is retained.
pub struct ProjectionCache<V> {
    entries: HashMap<String, CacheEntry<V>>,
    capacity: usize,
    sequence: u64,
    stats: ProjectionCacheStats,
}

impl<V> ProjectionCache<V> {
    /// A cache holding at most `capacity` projections.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            sequence: 0,
            stats: ProjectionCacheStats::default(),
        }
    }

    /// Number of cached projections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configured capacity (`0` = storage disabled).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Whether a projection for `commit_id` is cached. Does
    /// not count as an access.
    #[must_use]
    pub fn contains(&self, commit_id: &str) -> bool {
        self.entries.contains_key(commit_id)
    }

    /// Cumulative hit/miss/eviction/invalidation counts.
    #[must_use]
    pub fn stats(&self) -> ProjectionCacheStats {
        self.stats
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }

    /// Look up a projection without computing. Counts as an
    /// access for eviction order and statistics.
    pub fn get(&mut self, commit_id: &str) -> Option<&V> {
        let sequence = self.next_sequence();
        if let Some(entry) = self.entries.get_mut(commit_id) {
            entry.last_access = sequence;
            self.stats.hits = self.stats.hits.saturating_add(1);
            Some(&entry.value)
        } else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            None
        }
    }

    /// Look up a projection without affecting eviction order
    /// or statistics.
    #[must_use]
    pub fn peek(&self, commit_id: &str) -> Option<&V> {
        self.entries.get(commit_id).map(|entry| &entry.value)
    }

    /// Insert (or replace) the projection for a commit.
    /// Returns the replaced value, if any. Replacing with
    /// different parents or lamport invalidates cached
    /// descendants first, since they were projected from the
    /// old ancestry. With capacity `0` nothing is stored and
    /// the value is handed straight back.
    pub fn insert(
        &mut self,
        commit_id: String,
        parents: Vec<String>,
        lamport: u64,
        value: V,
    ) -> Option<V> {
        if self.capacity == 0 {
            return Some(value);
        }
        let mut parents = parents;
        parents.sort();
        parents.dedup();
        let stale_ancestry = self
            .entries
            .get(&commit_id)
            .is_some_and(|entry| entry.parents != parents || entry.lamport != lamport);
        if stale_ancestry {
            self.invalidate_descendants(&commit_id);
        }
        let sequence = self.next_sequence();
        let protected = commit_id.clone();
        let replaced = self.entries.insert(
            commit_id,
            CacheEntry {
                value,
                parents,
                lamport,
                last_access: sequence,
            },
        );
        self.evict_over_capacity(&protected);
        replaced.map(|entry| entry.value)
    }

    /// Return the cached projection for a commit, computing
    /// and caching it on a miss. If an entry exists but was
    /// projected from different parents or lamport than the
    /// caller now claims, it — and its descendants — are
    /// invalidated and the projection is recomputed: a cache
    /// hit is only ever served for the exact ancestry it was
    /// built from.
    pub fn get_or_compute(
        &mut self,
        commit_id: &str,
        parents: &[String],
        lamport: u64,
        compute: impl FnOnce() -> V,
    ) -> V
    where
        V: Clone,
    {
        let mut sorted_parents = parents.to_vec();
        sorted_parents.sort();
        sorted_parents.dedup();
        let fresh = self
            .entries
            .get(commit_id)
            .is_some_and(|entry| entry.parents == sorted_parents && entry.lamport == lamport);
        if fresh {
            let sequence = self.next_sequence();
            self.stats.hits = self.stats.hits.saturating_add(1);
            if let Some(entry) = self.entries.get_mut(commit_id) {
                entry.last_access = sequence;
                return entry.value.clone();
            }
        }
        self.stats.misses = self.stats.misses.saturating_add(1);
        let value = compute();
        if self.capacity > 0 {
            // insert() re-checks ancestry and cascades if the
            // stale entry had descendants.
            let _ = self.insert(
                commit_id.to_string(),
                sorted_parents,
                lamport,
                value.clone(),
            );
        }
        value
    }

    /// Drop the projection for `commit_id` and every cached
    /// descendant. Returns how many entries were dropped.
    /// Use when a commit is revoked, replaced, or its
    /// ancestry is pruned out from under it.
    pub fn invalidate(&mut self, commit_id: &str) -> usize {
        let mut doomed: BTreeSet<String> = BTreeSet::new();
        doomed.insert(commit_id.to_string());
        self.collect_descendants(&mut doomed);
        self.drop_entries(&doomed)
    }

    /// Drop every cached projection. Returns how many were
    /// dropped. Use on checkpoint adoption, where the root
    /// state changes under all existing projections.
    pub fn invalidate_all(&mut self) -> usize {
        let dropped = self.entries.len();
        self.entries.clear();
        self.stats.invalidations = self
            .stats
            .invalidations
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        dropped
    }

    fn invalidate_descendants(&mut self, commit_id: &str) -> usize {
        let mut doomed: BTreeSet<String> = BTreeSet::new();
        doomed.insert(commit_id.to_string());
        self.collect_descendants(&mut doomed);
        doomed.remove(commit_id);
        self.drop_entries(&doomed)
    }

    /// Grow `doomed` with every cached entry whose ancestry
    /// (through cached parent links) reaches a doomed id.
    /// Scans the entry set rather than keeping a reverse
    /// index, so memory stays bounded by capacity; at the
    /// default capacity this is trivially cheap.
    fn collect_descendants(&self, doomed: &mut BTreeSet<String>) {
        loop {
            let mut grew = false;
            for (id, entry) in &self.entries {
                if !doomed.contains(id)
                    && entry.parents.iter().any(|parent| doomed.contains(parent))
                {
                    doomed.insert(id.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
    }

    fn drop_entries(&mut self, doomed: &BTreeSet<String>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|id, _| !doomed.contains(id));
        let dropped = before - self.entries.len();
        self.stats.invalidations = self
            .stats
            .invalidations
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        dropped
    }

    fn evict_over_capacity(&mut self, protected: &str) {
        while self.entries.len() > self.capacity {
            let victim = self
                .entries
                .iter()
                .filter(|(id, _)| id.as_str() != protected)
                .min_by_key(|(_, entry)| entry.last_access)
                .map(|(id, _)| id.clone());
            let Some(victim) = victim else {
                break;
            };
            self.entries.remove(&victim);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
        }
    }
}

impl<V> Default for ProjectionCache<V> {
    fn default() -> Self {
        Self::new(DEFAULT_PROJECTION_CACHE_CAPACITY)
    }
}

impl<V: std::fmt::Debug> std::fmt::Debug for ProjectionCache<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectionCache")
            .field("len", &self.entries.len())
            .field("capacity", &self.capacity)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// A per-peer sync budget: at most `max_bytes` and
/// `max_commits` per `window_millis`. The byte limit over
/// the window is the rate limit; there is no separate burst
/// allowance, so a peer cannot front-load a window's whole
/// budget into one instant beyond what the window allows in
/// total.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncBudget {
    /// Most bytes one peer may sync per window.
    pub max_bytes_per_window: u64,
    /// Most commits one peer may sync per window. Bounded
    /// separately from bytes so many tiny commits cannot
    /// exhaust CPU while staying under the byte limit.
    pub max_commits_per_window: u64,
    /// Window length, milliseconds. Windows are fixed,
    /// anchored at a peer's first reservation after the
    /// previous window expired.
    pub window_millis: u64,
}

impl SyncBudget {
    /// The default budget (see the `DEFAULT_SYNC_*`
    /// constants).
    pub const DEFAULT: Self = Self {
        max_bytes_per_window: DEFAULT_SYNC_MAX_BYTES,
        max_commits_per_window: DEFAULT_SYNC_MAX_COMMITS,
        window_millis: DEFAULT_SYNC_WINDOW_MILLIS,
    };

    /// Build a budget, rejecting zero limits (a zero limit
    /// is a configuration error, not a way to disable sync —
    /// disable sync by not calling the tracker).
    ///
    /// # Errors
    ///
    /// [`BudgetConfigError`] naming the zero field.
    pub fn new(
        max_bytes_per_window: u64,
        max_commits_per_window: u64,
        window_millis: u64,
    ) -> Result<Self, BudgetConfigError> {
        if max_bytes_per_window == 0 {
            return Err(BudgetConfigError::Bytes);
        }
        if max_commits_per_window == 0 {
            return Err(BudgetConfigError::Commits);
        }
        if window_millis == 0 {
            return Err(BudgetConfigError::Window);
        }
        Ok(Self {
            max_bytes_per_window,
            max_commits_per_window,
            window_millis,
        })
    }

    /// Sustained byte rate the budget allows, bytes per
    /// second (integer division; `0` for a sub-byte-per-second
    /// budget).
    #[must_use]
    pub fn bytes_per_second(&self) -> u64 {
        self.max_bytes_per_window
            .saturating_mul(1_000)
            .checked_div(self.window_millis)
            .unwrap_or(0)
    }
}

impl Default for SyncBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a [`SyncBudget`] was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetConfigError {
    /// `max_bytes_per_window` was zero.
    Bytes,
    /// `max_commits_per_window` was zero.
    Commits,
    /// `window_millis` was zero.
    Window,
}

impl std::fmt::Display for BudgetConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bytes => write!(f, "sync byte budget must be non-zero"),
            Self::Commits => write!(f, "sync commit budget must be non-zero"),
            Self::Window => write!(f, "sync budget window must be non-zero"),
        }
    }
}

impl std::error::Error for BudgetConfigError {}

/// Why a sync reservation was denied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetDenyReason {
    /// The request itself is invalid (empty/oversize peer id,
    /// or a zero byte and commit count).
    InvalidRequest,
    /// The single request exceeds the whole window budget;
    /// waiting will never make it fit. Page it smaller.
    ExceedsWindowLimit,
    /// The peer's byte budget for this window is spent.
    BytesExhausted,
    /// The peer's commit budget for this window is spent.
    CommitsExhausted,
    /// The peer table is full and this peer is not tracked;
    /// denied rather than evicting an active peer's
    /// accounting (which would reset its budget).
    PeerTableFull,
}

/// A denied sync reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetDenied {
    /// Why it was denied.
    pub reason: BudgetDenyReason,
    /// Milliseconds until the peer's window resets, when
    /// waiting would help; `None` when it would not.
    pub retry_after_millis: Option<u64>,
    /// Bytes left in the peer's current window.
    pub remaining_bytes: u64,
    /// Commits left in the peer's current window.
    pub remaining_commits: u64,
}

/// A granted sync reservation, with what is left afterwards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetGrant {
    /// Bytes left in the peer's window after this grant.
    pub remaining_bytes: u64,
    /// Commits left in the peer's window after this grant.
    pub remaining_commits: u64,
    /// When the peer's current window ends (millis, same
    /// clock the caller passes in).
    pub window_ends_millis: u64,
}

#[derive(Clone, Copy, Debug)]
struct PeerWindow {
    window_start_millis: u64,
    bytes_used: u64,
    commits_used: u64,
}

/// Per-peer sync budget tracker. Pure local bookkeeping,
/// never transmitted: each side enforces its own budget on
/// what it sends and accepts. Time is supplied by the caller
/// (`now_millis`) so the tracker is deterministic and
/// testable; a clock that moves backwards is treated as
/// still inside the current window, never as a reset.
#[derive(Clone, Debug)]
pub struct PerPeerSyncBudgets {
    budget: SyncBudget,
    peers: BTreeMap<String, PeerWindow>,
    max_peers: usize,
}

impl PerPeerSyncBudgets {
    /// A tracker enforcing `budget` for at most
    /// [`MAX_SYNC_BUDGET_PEERS`] peers.
    #[must_use]
    pub fn new(budget: SyncBudget) -> Self {
        Self::with_max_peers(budget, MAX_SYNC_BUDGET_PEERS)
    }

    /// A tracker with an explicit peer-table cap. A cap of
    /// `0` denies every peer.
    #[must_use]
    pub fn with_max_peers(budget: SyncBudget, max_peers: usize) -> Self {
        Self {
            budget,
            peers: BTreeMap::new(),
            max_peers,
        }
    }

    /// The budget being enforced.
    #[must_use]
    pub fn budget(&self) -> SyncBudget {
        self.budget
    }

    /// Peers currently tracked (including expired windows not
    /// yet pruned).
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    fn window_expired(&self, window: &PeerWindow, now_millis: u64) -> bool {
        now_millis >= window.window_start_millis
            && now_millis - window.window_start_millis >= self.budget.window_millis
    }

    fn remaining_in(&self, window: Option<&PeerWindow>, now_millis: u64) -> (u64, u64) {
        match window {
            Some(window) if !self.window_expired(window, now_millis) => (
                self.budget
                    .max_bytes_per_window
                    .saturating_sub(window.bytes_used),
                self.budget
                    .max_commits_per_window
                    .saturating_sub(window.commits_used),
            ),
            _ => (
                self.budget.max_bytes_per_window,
                self.budget.max_commits_per_window,
            ),
        }
    }

    /// Bytes and commits left for `peer` in its current
    /// window, without mutating anything. An untracked or
    /// expired peer has the full budget.
    #[must_use]
    pub fn remaining(&self, peer: &str, now_millis: u64) -> (u64, u64) {
        self.remaining_in(self.peers.get(peer), now_millis)
    }

    /// Reserve `bytes` and `commits` of sync traffic for
    /// `peer`. On success the reservation is spent
    /// immediately; call [`PerPeerSyncBudgets::refund`] if
    /// the transfer then fails. Denials spend nothing.
    ///
    /// # Errors
    ///
    /// [`BudgetDenied`] with the reason, what remains, and
    /// when retrying could succeed.
    pub fn try_reserve(
        &mut self,
        peer: &str,
        bytes: u64,
        commits: u64,
        now_millis: u64,
    ) -> Result<BudgetGrant, BudgetDenied> {
        let (remaining_bytes, remaining_commits) = self.remaining(peer, now_millis);
        let denied = |reason, retry_after_millis| BudgetDenied {
            reason,
            retry_after_millis,
            remaining_bytes,
            remaining_commits,
        };
        if peer.is_empty() || peer.len() > MAX_SYNC_PEER_ID_LEN || (bytes == 0 && commits == 0) {
            return Err(denied(BudgetDenyReason::InvalidRequest, None));
        }
        if bytes > self.budget.max_bytes_per_window || commits > self.budget.max_commits_per_window
        {
            return Err(denied(BudgetDenyReason::ExceedsWindowLimit, None));
        }
        let tracked = self.peers.contains_key(peer);
        if !tracked && self.peers.len() >= self.max_peers {
            // Expired windows may be reclaimed to make room;
            // active accounting is never evicted.
            self.prune_expired(now_millis);
            if self.peers.len() >= self.max_peers {
                return Err(denied(BudgetDenyReason::PeerTableFull, None));
            }
        }
        let budget = self.budget;
        let window = self.peers.entry(peer.to_string()).or_insert(PeerWindow {
            window_start_millis: now_millis,
            bytes_used: 0,
            commits_used: 0,
        });
        if now_millis >= window.window_start_millis
            && now_millis - window.window_start_millis >= budget.window_millis
        {
            *window = PeerWindow {
                window_start_millis: now_millis,
                bytes_used: 0,
                commits_used: 0,
            };
        }
        let retry_after = Some(
            window
                .window_start_millis
                .saturating_add(budget.window_millis)
                .saturating_sub(now_millis),
        );
        if bytes
            > budget
                .max_bytes_per_window
                .saturating_sub(window.bytes_used)
        {
            return Err(denied(BudgetDenyReason::BytesExhausted, retry_after));
        }
        if commits
            > budget
                .max_commits_per_window
                .saturating_sub(window.commits_used)
        {
            return Err(denied(BudgetDenyReason::CommitsExhausted, retry_after));
        }
        window.bytes_used = window.bytes_used.saturating_add(bytes);
        window.commits_used = window.commits_used.saturating_add(commits);
        Ok(BudgetGrant {
            remaining_bytes: budget.max_bytes_per_window - window.bytes_used,
            remaining_commits: budget.max_commits_per_window - window.commits_used,
            window_ends_millis: window
                .window_start_millis
                .saturating_add(budget.window_millis),
        })
    }

    /// Give back a reservation whose transfer failed. Only
    /// refunds inside the window the reservation was spent
    /// in: if that window has already rolled over, the
    /// refund is a no-op rather than crediting the new
    /// window. Refunds clamp at zero used, so a double refund
    /// cannot mint budget.
    pub fn refund(&mut self, peer: &str, bytes: u64, commits: u64, now_millis: u64) {
        if let Some(window) = self.peers.get_mut(peer) {
            // No-op unless the peer's current window was already
            // open before `now_millis`: an elapsed window, or one
            // that only just opened at `now_millis`, cannot own
            // the failed reservation's spend, so a late refund
            // must not credit the fresh window.
            if now_millis <= window.window_start_millis
                || now_millis - window.window_start_millis >= self.budget.window_millis
            {
                return;
            }
            window.bytes_used = window.bytes_used.saturating_sub(bytes);
            window.commits_used = window.commits_used.saturating_sub(commits);
        }
    }

    /// Forget peers whose windows have expired. Returns how
    /// many were removed. Call periodically to bound the
    /// table; [`PerPeerSyncBudgets::try_reserve`] also does
    /// this when the table is full.
    pub fn prune_expired(&mut self, now_millis: u64) -> usize {
        let budget = self.budget;
        let before = self.peers.len();
        self.peers.retain(|_, window| {
            !(now_millis >= window.window_start_millis
                && now_millis - window.window_start_millis >= budget.window_millis)
        });
        before - self.peers.len()
    }
}

impl Default for PerPeerSyncBudgets {
    fn default() -> Self {
        Self::new(SyncBudget::DEFAULT)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn id(n: u64) -> String {
        format!("{n:064x}")
    }

    fn spec(heads: Vec<String>, covered_count: u64, lamport: u64) -> CheckpointSpec {
        CheckpointSpec {
            conversation_id: id(0x00c0_ffee),
            author: "alice".to_string(),
            heads,
            state_snapshot_hash: state_snapshot_hash(b"snapshot-v1"),
            covered_count,
            lamport,
            wall_millis: 1_700_000_000_000,
        }
    }

    fn signed(heads: Vec<String>, covered_count: u64, lamport: u64) -> CheckpointPayload {
        let keypair = HybridSigningKeypair::generate();
        CheckpointPayload::sign(spec(heads, covered_count, lamport), &keypair)
            .expect("well-formed spec signs")
    }

    /// Linear chain 1..=n, commit `i` at lamport `i - 1`.
    fn chain(n: u64) -> Vec<CommitMeta> {
        (1..=n)
            .map(|i| CommitMeta {
                id: id(i),
                parents: if i == 1 { Vec::new() } else { vec![id(i - 1)] },
                lamport: i - 1,
            })
            .collect()
    }

    #[test]
    fn checkpoint_sign_verify_round_trip() {
        let keypair = HybridSigningKeypair::generate();
        let payload =
            CheckpointPayload::sign(spec(vec![id(3), id(1)], 3, 3), &keypair).expect("signs");
        // Heads canonicalised; hashes committed.
        assert_eq!(payload.heads, vec![id(1), id(3)]);
        assert_eq!(
            payload.ancestry_heads_hash,
            ancestry_heads_hash(&[id(3), id(1), id(1)])
        );
        payload
            .verify_with_key(&keypair.verifying_key())
            .expect("verifies");
        payload
            .verify(&|author| (author == "alice").then(|| keypair.verifying_key()))
            .expect("resolver verifies");
        payload
            .verify_snapshot(b"snapshot-v1")
            .expect("snapshot matches");
        payload
            .verify_heads(&[id(3), id(1)])
            .expect("heads match in any order");
        // Id is stable and signature-independent.
        let mut unsigned = payload.clone();
        unsigned.signature.clear();
        assert_eq!(payload.id(), unsigned.id());
    }

    #[test]
    fn checkpoint_tampering_and_wrong_key_rejected() {
        let keypair = HybridSigningKeypair::generate();
        let other = HybridSigningKeypair::generate();
        let payload = CheckpointPayload::sign(spec(vec![id(1)], 1, 1), &keypair).expect("signs");
        assert_eq!(
            payload.verify_with_key(&other.verifying_key()),
            Err(CheckpointError::BadSignature)
        );
        assert_eq!(
            payload.verify(&|_| None),
            Err(CheckpointError::UnknownAuthor)
        );
        for tamper in [
            |p: &mut CheckpointPayload| p.lamport += 1,
            |p: &mut CheckpointPayload| p.covered_count += 1,
            |p: &mut CheckpointPayload| p.state_snapshot_hash = state_snapshot_hash(b"forged"),
            |p: &mut CheckpointPayload| p.author = "mallory".to_string(),
            |p: &mut CheckpointPayload| p.wall_millis += 1,
        ] {
            let mut forged = payload.clone();
            tamper(&mut forged);
            assert_eq!(
                forged.verify_with_key(&keypair.verifying_key()),
                Err(CheckpointError::BadSignature),
                "tampered payload must not verify"
            );
        }
        assert_eq!(
            payload.verify_snapshot(b"snapshot-v2"),
            Err(CheckpointError::SnapshotHashMismatch)
        );
        assert_eq!(
            payload.verify_heads(&[id(2)]),
            Err(CheckpointError::HeadsHashMismatch)
        );
    }

    #[test]
    fn checkpoint_malformed_specs_refused_before_signing() {
        let keypair = HybridSigningKeypair::generate();
        let bad_specs = [
            spec(Vec::new(), 1, 1),
            spec(vec![id(1)], 0, 1),
            spec(vec![id(1)], 1, 0),
            spec(vec!["not-an-id".to_string()], 1, 1),
            CheckpointSpec {
                conversation_id: "nope".to_string(),
                ..spec(vec![id(1)], 1, 1)
            },
            CheckpointSpec {
                author: String::new(),
                ..spec(vec![id(1)], 1, 1)
            },
            CheckpointSpec {
                state_snapshot_hash: "abcd".to_string(),
                ..spec(vec![id(1)], 1, 1)
            },
        ];
        for bad in bad_specs {
            assert!(matches!(
                CheckpointPayload::sign(bad, &keypair),
                Err(CheckpointError::Malformed(_))
            ));
        }
        // A received payload with unsorted heads or a heads
        // hash that lies about the list is malformed, however
        // good its signature is.
        let mut payload = signed(vec![id(1), id(2)], 2, 2);
        payload.heads.reverse();
        assert!(matches!(
            payload.validate(),
            Err(CheckpointError::Malformed(_))
        ));
        let mut payload = signed(vec![id(1)], 1, 1);
        payload.ancestry_heads_hash = ancestry_heads_hash(&[id(2)]);
        assert!(matches!(
            payload.validate(),
            Err(CheckpointError::Malformed(_))
        ));
        let mut payload = signed(vec![id(1)], 1, 1);
        payload.signature = "zz".to_string();
        assert!(matches!(
            payload.validate(),
            Err(CheckpointError::Malformed(_))
        ));
    }

    #[test]
    fn snapshot_hash_matches_dag_state_hash_domain() {
        // conversation_dag::state_hash is BLAKE3("aether dag
        // state v1" || canonical JSON); ours over the same
        // bytes must agree byte-for-byte.
        let json = br#"{"members":{}}"#;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aether dag state v1");
        hasher.update(json);
        assert_eq!(
            state_snapshot_hash(json),
            hasher.finalize().to_hex().to_string()
        );
    }

    #[test]
    fn pruning_linear_chain_retains_head_and_recent() {
        let commits = chain(10);
        let checkpoint = signed(vec![id(10)], 10, 10);
        let policy = PrunePolicy {
            retain_recent_commits: 3,
            retain_lamport_window: 0,
            min_prune_batch: 1,
        };
        let plan = pruning_eligibility(&checkpoint, &commits, &[id(10)], &policy);
        assert!(!plan.is_blocked(), "{plan:?}");
        assert_eq!(plan.covered.len(), 10);
        // Newest three (8, 9, 10) retained as anchors.
        assert_eq!(plan.eligible, (1..=7).map(id).collect::<BTreeSet<_>>());
        assert_eq!(plan.retained, (8..=10).map(id).collect::<BTreeSet<_>>());
    }

    #[test]
    fn pruning_never_touches_uncovered_or_current_heads() {
        let mut commits = chain(6);
        // Concurrent fork off commit 2, not covered by a
        // checkpoint on the main chain head.
        commits.push(CommitMeta {
            id: id(100),
            parents: vec![id(2)],
            lamport: 2,
        });
        commits.push(CommitMeta {
            id: id(101),
            parents: vec![id(100)],
            lamport: 3,
        });
        let checkpoint = signed(vec![id(6)], 6, 6);
        let policy = PrunePolicy {
            retain_recent_commits: 0,
            retain_lamport_window: 0,
            min_prune_batch: 1,
        };
        // Commit 3 is also a current head (someone is still
        // syncing from it): retained despite being covered.
        let plan = pruning_eligibility(&checkpoint, &commits, &[id(6), id(3)], &policy);
        assert!(!plan.is_blocked(), "{plan:?}");
        assert!(plan.retained.contains(&id(100)));
        assert!(plan.retained.contains(&id(101)));
        assert!(plan.retained.contains(&id(3)));
        assert!(plan.retained.contains(&id(6)), "checkpoint head retained");
        assert_eq!(
            plan.eligible,
            [id(1), id(2), id(4), id(5)]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn pruning_lamport_window_retains() {
        let commits = chain(10);
        let checkpoint = signed(vec![id(10)], 10, 10);
        let policy = PrunePolicy {
            retain_recent_commits: 0,
            retain_lamport_window: 4,
            min_prune_batch: 1,
        };
        let plan = pruning_eligibility(&checkpoint, &commits, &[], &policy);
        assert!(!plan.is_blocked(), "{plan:?}");
        // Lamports 6..=9 (commits 7..=10) within 4 of 10.
        assert_eq!(plan.eligible, (1..=6).map(id).collect::<BTreeSet<_>>());
    }

    #[test]
    fn pruning_blocked_cases_prune_nothing() {
        let commits = chain(5);
        let policy = PrunePolicy::default();
        // Missing head.
        let plan = pruning_eligibility(&signed(vec![id(99)], 1, 1), &commits, &[], &policy);
        assert_eq!(plan.blocked, Some(PruneBlock::MissingHead(id(99))));
        assert!(plan.eligible.is_empty());
        assert_eq!(plan.retained.len(), 5);
        // Covered count lies.
        let plan = pruning_eligibility(&signed(vec![id(5)], 4, 5), &commits, &[], &policy);
        assert_eq!(
            plan.blocked,
            Some(PruneBlock::CoveredCountMismatch {
                claimed: 4,
                found: 5
            })
        );
        // Missing ancestor: commit 3's parent is unknown.
        let holed: Vec<CommitMeta> = chain(5)
            .into_iter()
            .filter(|meta| meta.id != id(2))
            .collect();
        let plan = pruning_eligibility(&signed(vec![id(5)], 4, 5), &holed, &[], &policy);
        assert_eq!(plan.blocked, Some(PruneBlock::MissingAncestor(id(2))));
        // Conflicting duplicate metadata.
        let mut conflicting = chain(3);
        conflicting.push(CommitMeta {
            id: id(2),
            parents: Vec::new(),
            lamport: 1,
        });
        let plan = pruning_eligibility(&signed(vec![id(3)], 3, 3), &conflicting, &[], &policy);
        assert_eq!(plan.blocked, Some(PruneBlock::DuplicateConflict(id(2))));
        // Cycle in the covered ancestry.
        let cyclic = vec![
            CommitMeta {
                id: id(1),
                parents: vec![id(2)],
                lamport: 0,
            },
            CommitMeta {
                id: id(2),
                parents: vec![id(1)],
                lamport: 1,
            },
        ];
        let plan = pruning_eligibility(&signed(vec![id(2)], 2, 2), &cyclic, &[], &policy);
        assert!(matches!(plan.blocked, Some(PruneBlock::CyclicAncestry(_))));
        assert!(plan.eligible.is_empty());
    }

    #[test]
    fn pruning_below_min_batch_blocked() {
        let commits = chain(5);
        let checkpoint = signed(vec![id(5)], 5, 5);
        let policy = PrunePolicy {
            retain_recent_commits: 4,
            retain_lamport_window: 0,
            min_prune_batch: 2,
        };
        let plan = pruning_eligibility(&checkpoint, &commits, &[], &policy);
        assert_eq!(
            plan.blocked,
            Some(PruneBlock::BelowMinBatch {
                eligible: 1,
                min: 2
            })
        );
        assert!(plan.eligible.is_empty());
        assert_eq!(plan.retained.len(), 5);
    }

    #[test]
    fn cache_hit_miss_and_compute_once() {
        let mut cache: ProjectionCache<String> = ProjectionCache::new(4);
        let computes = Cell::new(0);
        let compute = || {
            computes.set(computes.get() + 1);
            "state".to_string()
        };
        assert_eq!(cache.get_or_compute(&id(1), &[], 0, compute), "state");
        assert_eq!(cache.get_or_compute(&id(1), &[], 0, compute), "state");
        assert_eq!(computes.get(), 1, "second lookup served from cache");
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.get(&id(1)).map(String::as_str), Some("state"));
        assert_eq!(cache.get(&id(2)), None);
        assert_eq!(cache.peek(&id(1)).map(String::as_str), Some("state"));
    }

    #[test]
    fn cache_invalidation_cascades_to_descendants_only() {
        let mut cache: ProjectionCache<u64> = ProjectionCache::new(16);
        cache.insert(id(1), Vec::new(), 0, 1);
        cache.insert(id(2), vec![id(1)], 1, 2);
        cache.insert(id(3), vec![id(2)], 2, 3);
        // Sibling fork off the genesis.
        cache.insert(id(4), vec![id(1)], 1, 4);
        cache.insert(id(5), Vec::new(), 0, 5);
        assert_eq!(cache.invalidate(&id(2)), 2, "commit 2 and descendant 3");
        assert!(!cache.contains(&id(2)));
        assert!(!cache.contains(&id(3)));
        assert!(cache.contains(&id(1)));
        assert!(cache.contains(&id(4)), "sibling fork survives");
        assert!(cache.contains(&id(5)), "unrelated entry survives");
        assert_eq!(cache.stats().invalidations, 2);
        assert_eq!(cache.invalidate_all(), 3);
        assert!(cache.is_empty());
    }

    #[test]
    fn cache_stale_ancestry_recomputes_and_cascades() {
        let mut cache: ProjectionCache<String> = ProjectionCache::new(16);
        cache.insert(id(1), Vec::new(), 0, "a".to_string());
        cache.insert(id(2), vec![id(1)], 1, "b".to_string());
        // Same id, different parents: the cached projection
        // (and its descendant's) must not be served.
        let value = cache.get_or_compute(&id(1), &[id(9)], 0, || "a2".to_string());
        assert_eq!(value, "a2");
        assert!(!cache.contains(&id(2)), "descendant invalidated");
        assert_eq!(cache.peek(&id(1)).map(String::as_str), Some("a2"));
    }

    #[test]
    fn cache_capacity_evicts_least_recently_used() {
        let mut cache: ProjectionCache<u64> = ProjectionCache::new(2);
        cache.insert(id(1), Vec::new(), 0, 1);
        cache.insert(id(2), Vec::new(), 0, 2);
        // Touch 1 so 2 becomes least recently used.
        assert_eq!(cache.get(&id(1)), Some(&1));
        cache.insert(id(3), Vec::new(), 0, 3);
        assert!(cache.contains(&id(1)));
        assert!(!cache.contains(&id(2)), "LRU entry evicted");
        assert!(cache.contains(&id(3)));
        assert_eq!(cache.stats().evictions, 1);
        // Capacity zero disables storage entirely.
        let mut disabled: ProjectionCache<u64> = ProjectionCache::new(0);
        assert_eq!(disabled.insert(id(1), Vec::new(), 0, 7), Some(7));
        assert!(disabled.is_empty());
        assert_eq!(disabled.get_or_compute(&id(1), &[], 0, || 7), 7);
        assert!(disabled.is_empty());
    }

    fn budget() -> SyncBudget {
        SyncBudget::new(1_000, 10, 60_000).expect("valid budget")
    }

    #[test]
    fn budget_config_rejects_zeros() {
        assert_eq!(SyncBudget::new(0, 1, 1), Err(BudgetConfigError::Bytes));
        assert_eq!(SyncBudget::new(1, 0, 1), Err(BudgetConfigError::Commits));
        assert_eq!(SyncBudget::new(1, 1, 0), Err(BudgetConfigError::Window));
        assert_eq!(budget().bytes_per_second(), 16);
        assert_eq!(
            SyncBudget::DEFAULT.window_millis,
            DEFAULT_SYNC_WINDOW_MILLIS
        );
    }

    #[test]
    fn budget_reserve_deny_and_window_rollover() {
        let mut budgets = PerPeerSyncBudgets::new(budget());
        let grant = budgets.try_reserve("peer-a", 600, 4, 1_000).expect("fits");
        assert_eq!(grant.remaining_bytes, 400);
        assert_eq!(grant.remaining_commits, 6);
        assert_eq!(grant.window_ends_millis, 61_000);
        // Byte budget spent for this window.
        let denied = budgets
            .try_reserve("peer-a", 401, 1, 2_000)
            .expect_err("over byte budget");
        assert_eq!(denied.reason, BudgetDenyReason::BytesExhausted);
        assert_eq!(denied.retry_after_millis, Some(59_000));
        assert_eq!(denied.remaining_bytes, 400);
        // A different peer has its own budget.
        budgets
            .try_reserve("peer-b", 1_000, 10, 2_000)
            .expect("peer-b unaffected");
        // Commit budget binds independently of bytes.
        budgets
            .try_reserve("peer-a", 0, 6, 3_000)
            .expect("spends last commits");
        let denied = budgets
            .try_reserve("peer-a", 0, 1, 3_000)
            .expect_err("over commit budget");
        assert_eq!(denied.reason, BudgetDenyReason::CommitsExhausted);
        // Window rollover resets.
        let grant = budgets
            .try_reserve("peer-a", 1_000, 10, 61_000)
            .expect("new window");
        assert_eq!(grant.remaining_bytes, 0);
        assert_eq!(budgets.remaining("peer-a", 61_000), (0, 0));
        assert_eq!(budgets.remaining("never-seen", 61_000), (1_000, 10));
    }

    #[test]
    fn budget_oversize_invalid_and_backwards_clock() {
        let mut budgets = PerPeerSyncBudgets::new(budget());
        // Bigger than the whole window: waiting cannot help.
        let denied = budgets
            .try_reserve("peer-a", 1_001, 1, 0)
            .expect_err("oversize");
        assert_eq!(denied.reason, BudgetDenyReason::ExceedsWindowLimit);
        assert_eq!(denied.retry_after_millis, None);
        for (peer, bytes, commits) in [("", 1, 1), ("peer-a", 0, 0)] {
            let denied = budgets
                .try_reserve(peer, bytes, commits, 0)
                .expect_err("invalid");
            assert_eq!(denied.reason, BudgetDenyReason::InvalidRequest);
        }
        budgets
            .try_reserve("peer-a", 1_000, 10, 50_000)
            .expect("spends all");
        // Clock jumps backwards: not a reset.
        let denied = budgets
            .try_reserve("peer-a", 1, 1, 10_000)
            .expect_err("backwards clock does not reset");
        assert_eq!(denied.reason, BudgetDenyReason::BytesExhausted);
        assert_eq!(budgets.remaining("peer-a", 10_000), (0, 0));
    }

    #[test]
    fn budget_refund_and_peer_table_cap() {
        let mut budgets = PerPeerSyncBudgets::with_max_peers(budget(), 2);
        budgets.try_reserve("peer-a", 800, 8, 0).expect("fits");
        budgets.refund("peer-a", 300, 3, 1_000);
        assert_eq!(budgets.remaining("peer-a", 1_000), (500, 5));
        // Double refund clamps instead of minting budget.
        budgets.refund("peer-a", 10_000, 10_000, 1_000);
        assert_eq!(budgets.remaining("peer-a", 1_000), (1_000, 10));
        // A refund for a reservation from an expired window
        // does not credit the new window.
        budgets
            .try_reserve("peer-a", 500, 5, 60_000)
            .expect("new window");
        budgets
            .try_reserve("peer-a", 100, 1, 120_000)
            .expect("next window");
        budgets.refund("peer-a", 500, 5, 120_000);
        assert_eq!(budgets.remaining("peer-a", 120_000), (900, 9));
        // Table cap: a third active peer is denied, not
        // swapped in over an active peer's accounting.
        budgets
            .try_reserve("peer-b", 1, 1, 120_000)
            .expect("second peer");
        let denied = budgets
            .try_reserve("peer-c", 1, 1, 120_000)
            .expect_err("table full");
        assert_eq!(denied.reason, BudgetDenyReason::PeerTableFull);
        // Once windows expire, expired peers are reclaimed.
        budgets
            .try_reserve("peer-c", 1, 1, 180_000)
            .expect("expired reclaimed");
        assert_eq!(budgets.tracked_peers(), 1);
        assert_eq!(budgets.prune_expired(1_000_000), 1);
        assert_eq!(budgets.tracked_peers(), 0);
    }
}
