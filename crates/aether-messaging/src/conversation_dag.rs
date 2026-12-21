//! Causal conversation DAG: the convergence layer groups lack.
//!
//! Clean-room note: this module is an original design informed
//! only by the *concept* (seen in other serverless messengers)
//! that a conversation can be a replicated, content-addressed
//! commit graph rather than a stream of fan-out frames. No code,
//! wire format, or data layout is taken from any other project;
//! in particular this is not git and uses no git objects.
//!
//! # Why Aether needs it
//!
//! Today a group message is fanned out per member under a shared
//! key (`group.rs`) and ordered by wall clock, channel history
//! is an admin-served paged snapshot (`channel_history.rs`), and
//! edits/reactions are unanchored frames (`edit.rs`,
//! `envelope.rs`). That has no answer for: two members posting
//! while partitioned from each other, a member returning after
//! days offline, a late joiner fetching group (not channel)
//! history from *any* member rather than trusting one admin's
//! snapshot, or proving that a poster was actually a member —
//! and not already banned — at the point in history they wrote.
//!
//! # Design
//!
//! Every conversation event is a [`Commit`]:
//!
//! - **Content-addressed.** The commit id is the BLAKE3 hash of
//!   its canonical signing bytes; the genesis commit's id *is*
//!   the conversation id. Tampering with any field changes the
//!   id and breaks the signature.
//! - **Causally parented.** `parents` names the heads the author
//!   had seen. Concurrent commits simply have disjoint ancestry;
//!   the next commit by anyone who has seen both merges the fork
//!   by naming both heads. No merge commit type is needed.
//! - **Hybrid-signed** (Ed25519 + ML-DSA-65, the existing
//!   identity scheme) by the author. The caller supplies a key
//!   resolver (`author id -> HybridVerifyingKey`) from identities
//!   it already exchanged; this module never trusts a key carried
//!   inside a commit, so a commit cannot self-certify.
//! - **Role-at-commit validated.** A commit is accepted only if
//!   its author held a role permitting that event in the state
//!   projected from its *parents* — not from the receiver's
//!   current state. A post written concurrently with (causally
//!   before seeing) the author's ban is valid history; a post
//!   whose parents already include the ban is rejected, whoever
//!   relays it and whenever it arrives.
//! - **Deterministically linearized.** Topological order with a
//!   `(lamport, author, id)` tie-break, so every peer holding
//!   the same commit set projects byte-identical state regardless
//!   of arrival order. Lamport is pinned to `max(parent) + 1`
//!   (genesis: 0) so nobody can inflate it to win ordering.
//!   Wall-clock time is display metadata only.
//! - **Anti-entropy sync.** Peers exchange [`SyncOffer`]s (their
//!   heads); [`ConversationDag::missing_for`] returns exactly
//!   the commits the other side lacks, parents first, paged by a
//!   caller-chosen limit, and [`ConversationDag::merge_page`]
//!   ingests a page idempotently. Any member can serve history;
//!   every commit is self-authenticating, so the server of a
//!   page needs no trust — unlike the admin-only channel history
//!   snapshot. A late joiner clones by syncing from empty heads.
//!
//! Edits, deletes and reactions are commits too, anchored to
//! their target by id and required to causally descend from it,
//! so history merge can never apply an edit to a message the
//! editor had not seen, and concurrent edits resolve by the same
//! deterministic linearization on every peer.
//!
//! # Honest limits
//!
//! This is the pure core: no transport, persistence, or UI wiring
//! yet, and it does not replace the group key — commit bodies
//! here are plaintext inside whatever encrypted channel carries
//! them (the existing group-key fan-out or a 1:1 ratchet), and
//! key rotation on membership change remains `group.rs`'s job.
//! Concurrent membership changes that conflict (promote vs ban
//! of the same peer from the same parents) both validate; the
//! projection applies them in linearization order, last wins,
//! identically everywhere — convergence, not intent recovery.
//! History is retained in full; pruning/checkpointing old
//! ancestry is future work, as is serving pages over the wire.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use serde::{Deserialize, Serialize};

/// Most parents one commit may name (a merge of many forks).
/// Flow-control bound, not a member cap: extra heads are merged
/// by a following commit.
pub const MAX_PARENTS: usize = 16;
/// Largest message/edit body carried in one commit.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Largest reaction string (one grapheme cluster plus joiners).
pub const MAX_REACTION_BYTES: usize = 64;
/// Largest conversation title in the genesis commit.
pub const MAX_TITLE_BYTES: usize = 256;
/// Hex length of a commit / conversation id (BLAKE3-256).
pub const ID_HEX_LEN: usize = 64;

const DOMAIN: &[u8] = b"aether conversation dag commit v1";

/// A member's role at a point in the DAG. Extends the
/// owner/admin/member ladder of `roles.rs` with the three
/// non-member states a replicated history must distinguish:
/// invited (may join, may not post), banned (may not rejoin
/// until unbanned and re-invited) and left (may be re-invited).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DagRole {
    /// Creator (or transferee); only role that promotes,
    /// demotes, bans admins, or transfers ownership.
    Owner,
    /// May invite, ban/unban plain members, and post.
    Admin,
    /// May post, react, edit/delete own messages, and leave.
    Member,
    /// Invited; may join, nothing else.
    Invited,
    /// Banned; may do nothing until unbanned and re-invited.
    Banned,
    /// Left (or unbanned); may be re-invited.
    Left,
}

impl DagRole {
    /// Whether this role may post messages and reactions.
    #[must_use]
    pub const fn can_post(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Member)
    }

    /// Whether this role may invite and ban/unban plain members.
    #[must_use]
    pub const fn is_admin_like(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// What a commit does. Membership events name their subject;
/// message-targeting events name the target commit id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DagEvent {
    /// First commit; its id becomes the conversation id and
    /// its author the owner.
    Genesis {
        /// Conversation title at creation.
        title: String,
    },
    /// Admin invites `peer` (unknown or previously left).
    Invite {
        /// Peer being invited.
        peer: String,
    },
    /// Invited author accepts and becomes a member.
    Join,
    /// Author leaves (owner must transfer ownership first).
    Leave,
    /// Owner promotes a member to admin.
    Promote {
        /// Member being promoted.
        peer: String,
    },
    /// Owner demotes an admin to member.
    Demote {
        /// Admin being demoted.
        peer: String,
    },
    /// Admin bans a member/invited/left peer; owner may also
    /// ban an admin.
    Ban {
        /// Peer being banned.
        peer: String,
    },
    /// Admin unbans; the peer becomes `Left` and needs a fresh
    /// invite to return.
    Unban {
        /// Peer being unbanned.
        peer: String,
    },
    /// Owner hands ownership to an admin or member, becoming
    /// an admin.
    TransferOwnership {
        /// New owner.
        peer: String,
    },
    /// A message. The commit id is the message id.
    Message {
        /// Message text.
        body: String,
    },
    /// Author edits own earlier message.
    Edit {
        /// Target message commit id.
        target: String,
        /// Replacement text.
        body: String,
    },
    /// Author deletes own earlier message (tombstone).
    Delete {
        /// Target message commit id.
        target: String,
    },
    /// Author adds or removes a reaction on a message.
    Reaction {
        /// Target message commit id.
        target: String,
        /// Reaction string, e.g. an emoji.
        reaction: String,
        /// `true` adds, `false` removes the author's reaction.
        add: bool,
    },
}

/// One signed, content-addressed conversation event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Commit {
    /// Genesis commit id; empty on the genesis commit itself.
    pub conversation_id: String,
    /// Heads the author had seen, sorted, deduplicated.
    pub parents: Vec<String>,
    /// Author peer id (resolved to a key by the caller).
    pub author: String,
    /// `max(parent lamport) + 1`; 0 for genesis.
    pub lamport: u64,
    /// Author wall clock, milliseconds. Display only; never
    /// used for ordering or validation.
    pub wall_millis: u64,
    /// The event.
    pub event: DagEvent,
    /// Hybrid signature over [`Commit::signing_bytes`], hex.
    pub signature: String,
}

impl Commit {
    /// Canonical bytes that are hashed for the id and signed.
    /// Every field is length-prefixed so no field split can
    /// alias another commit.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_field(&mut out, DOMAIN);
        push_field(&mut out, self.conversation_id.as_bytes());
        push_u64(&mut out, self.parents.len() as u64);
        for parent in &self.parents {
            push_field(&mut out, parent.as_bytes());
        }
        push_field(&mut out, self.author.as_bytes());
        push_u64(&mut out, self.lamport);
        push_u64(&mut out, self.wall_millis);
        encode_event(&self.event, &mut out);
        out
    }

    /// Content address of this commit (hex BLAKE3 of the
    /// signing bytes). For a genesis commit this is also the
    /// conversation id.
    #[must_use]
    pub fn id(&self) -> String {
        blake3::hash(&self.signing_bytes()).to_hex().to_string()
    }

    /// Build and sign a commit. Parents are sorted and
    /// deduplicated here so honest authors cannot produce a
    /// non-canonical parent list.
    #[must_use]
    pub fn sign(
        conversation_id: String,
        mut parents: Vec<String>,
        author: String,
        lamport: u64,
        wall_millis: u64,
        event: DagEvent,
        keypair: &HybridSigningKeypair,
    ) -> Self {
        parents.sort();
        parents.dedup();
        let mut commit = Self {
            conversation_id,
            parents,
            author,
            lamport,
            wall_millis,
            event,
            signature: String::new(),
        };
        let signature = keypair.sign(&commit.signing_bytes());
        commit.signature = to_hex(&signature.to_bytes());
        commit
    }
}

/// Why a commit was rejected. Rejection is permanent for that
/// exact commit (its content is immutable), except
/// [`DagError::UnknownParent`], which a later sync page can cure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DagError {
    /// Malformed shape: bad id, oversize field, unsorted or
    /// duplicate parents, empty body, and the like.
    Malformed(&'static str),
    /// Signature missing, unparseable, or not the author's.
    BadSignature,
    /// Author id has no key in the caller's resolver.
    UnknownAuthor,
    /// A named parent is not in this DAG yet.
    UnknownParent(String),
    /// Commit belongs to a different conversation, or a second
    /// genesis was offered.
    WrongConversation,
    /// Lamport is not exactly `max(parent) + 1` (0 for genesis).
    BadLamport,
    /// Author's role at the commit's parents does not permit
    /// this event.
    NotPermitted(&'static str),
    /// Edit/delete/reaction target is not a message in the
    /// commit's ancestry.
    BadTarget,
}

impl std::fmt::Display for DagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed commit: {why}"),
            Self::BadSignature => write!(f, "bad commit signature"),
            Self::UnknownAuthor => write!(f, "unknown commit author"),
            Self::UnknownParent(id) => write!(f, "unknown parent commit {id}"),
            Self::WrongConversation => write!(f, "commit for another conversation"),
            Self::BadLamport => write!(f, "lamport is not max(parent)+1"),
            Self::NotPermitted(why) => write!(f, "not permitted: {why}"),
            Self::BadTarget => write!(f, "target is not an ancestor message"),
        }
    }
}

impl std::error::Error for DagError {}

/// Result of inserting one commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsertOutcome {
    /// New commit stored.
    Inserted,
    /// Already held; nothing changed (sync is idempotent).
    Duplicate,
}

/// One message as projected from the DAG.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProjectedMessage {
    /// Author peer id.
    pub author: String,
    /// Current text (empty once deleted).
    pub body: String,
    /// Whether any edit commit has applied.
    pub edited: bool,
    /// Whether a delete tombstone has applied.
    pub deleted: bool,
    /// Reaction string -> authors currently reacting with it.
    pub reactions: BTreeMap<String, BTreeSet<String>>,
    /// Author wall clock of the original message.
    pub wall_millis: u64,
}

/// Conversation state projected from a commit set. Identical
/// for every peer holding the same set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DagState {
    /// Title from the genesis commit.
    pub title: String,
    /// Role per known peer.
    pub roles: BTreeMap<String, DagRole>,
    /// Messages by commit id.
    pub messages: BTreeMap<String, ProjectedMessage>,
    /// Message ids in deterministic display order.
    pub message_order: Vec<String>,
}

impl DagState {
    /// Role of `peer`, if known.
    #[must_use]
    pub fn role(&self, peer: &str) -> Option<DagRole> {
        self.roles.get(peer).copied()
    }
}

/// What a peer advertises to start anti-entropy sync.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SyncOffer {
    /// Conversation id (empty before genesis is known).
    pub conversation_id: String,
    /// Current heads: commits no held commit names as parent.
    pub heads: Vec<String>,
    /// Total commits held (progress display / sanity).
    pub commit_count: usize,
}

/// One page of commits a peer is missing, parents first.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SyncPage {
    /// Commits to merge, in an order [`ConversationDag::merge_page`]
    /// can ingest directly.
    pub commits: Vec<Commit>,
    /// `true` when this page completes the transfer; otherwise
    /// request again with updated heads for the next page.
    pub complete: bool,
}

/// Outcome of merging a sync page.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MergeReport {
    /// Commits newly stored.
    pub inserted: usize,
    /// Commits already held.
    pub duplicates: usize,
    /// `(commit id, error)` for each rejected commit. A
    /// rejected commit's children in the same page then fail
    /// with `UnknownParent` and are listed too.
    pub rejected: Vec<(String, DagError)>,
}

/// A replicated conversation: the commit set plus its
/// conversation id once genesis is known.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConversationDag {
    conversation_id: Option<String>,
    commits: BTreeMap<String, Commit>,
}

impl ConversationDag {
    /// Empty DAG (a late joiner before its first sync page).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Conversation id, once the genesis commit is held.
    #[must_use]
    pub fn conversation_id(&self) -> Option<&str> {
        self.conversation_id.as_deref()
    }

    /// Number of commits held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.commits.len()
    }

    /// Whether no commits are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.commits.is_empty()
    }

    /// Whether commit `id` is held.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        self.commits.contains_key(id)
    }

    /// Commit by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Commit> {
        self.commits.get(id)
    }

    /// Current heads, sorted: held commits that no held commit
    /// names as a parent. More than one head means a fork that
    /// the next local commit will merge by naming them all
    /// (subject to [`MAX_PARENTS`]).
    #[must_use]
    pub fn heads(&self) -> Vec<String> {
        let mut referenced: BTreeSet<&str> = BTreeSet::new();
        for commit in self.commits.values() {
            for parent in &commit.parents {
                referenced.insert(parent.as_str());
            }
        }
        self.commits
            .keys()
            .filter(|id| !referenced.contains(id.as_str()))
            .cloned()
            .collect()
    }

    /// Lamport value for the next local commit on `parents`.
    #[must_use]
    pub fn next_lamport(&self, parents: &[String]) -> u64 {
        parents
            .iter()
            .filter_map(|id| self.commits.get(id))
            .map(|commit| commit.lamport)
            .max()
            .map_or(0, |max| max + 1)
    }

    /// Validate and store one commit. `resolve_key` maps an
    /// author peer id to the verifying key the caller already
    /// trusts for that peer; returning `None` rejects the
    /// commit, so unknown authors can never inject history.
    ///
    /// # Errors
    /// See [`DagError`]; the DAG is unchanged on error.
    pub fn insert(
        &mut self,
        commit: Commit,
        resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> Result<InsertOutcome, DagError> {
        check_shape(&commit)?;
        let id = commit.id();
        if self.commits.contains_key(&id) {
            return Ok(InsertOutcome::Duplicate);
        }
        let key = resolve_key(&commit.author).ok_or(DagError::UnknownAuthor)?;
        let signature = from_hex(&commit.signature)
            .and_then(|bytes| HybridSignature::from_bytes(&bytes).ok())
            .ok_or(DagError::BadSignature)?;
        HybridSigningKeypair::verify(&key, &commit.signing_bytes(), &signature)
            .map_err(|_| DagError::BadSignature)?;

        let is_genesis = matches!(commit.event, DagEvent::Genesis { .. });
        if is_genesis {
            if !commit.parents.is_empty() || !commit.conversation_id.is_empty() {
                return Err(DagError::Malformed(
                    "genesis has parents or conversation id",
                ));
            }
            if self.conversation_id.is_some() {
                return Err(DagError::WrongConversation);
            }
            if commit.lamport != 0 {
                return Err(DagError::BadLamport);
            }
            self.conversation_id = Some(id.clone());
            self.commits.insert(id, commit);
            return Ok(InsertOutcome::Inserted);
        }

        match &self.conversation_id {
            Some(expected) if *expected == commit.conversation_id => {}
            _ => return Err(DagError::WrongConversation),
        }
        if commit.parents.is_empty() {
            return Err(DagError::Malformed("non-genesis commit without parents"));
        }
        for parent in &commit.parents {
            if !self.commits.contains_key(parent) {
                return Err(DagError::UnknownParent(parent.clone()));
            }
        }
        if commit.lamport != self.next_lamport(&commit.parents) {
            return Err(DagError::BadLamport);
        }
        let parent_state = self.project(&self.ancestors_of(&commit.parents));
        check_permission(&commit, &parent_state)?;
        self.commits.insert(id, commit);
        Ok(InsertOutcome::Inserted)
    }

    /// Deterministic display order of all held commits:
    /// topological, ties broken by `(lamport, author, id)`.
    #[must_use]
    pub fn linearized(&self) -> Vec<&Commit> {
        let all: BTreeSet<String> = self.commits.keys().cloned().collect();
        self.linearize(&all)
            .into_iter()
            .filter_map(|id| self.commits.get(&id))
            .collect()
    }

    /// Projected state of everything held.
    #[must_use]
    pub fn state(&self) -> DagState {
        let all: BTreeSet<String> = self.commits.keys().cloned().collect();
        self.project(&all)
    }

    /// Advertisement for anti-entropy sync.
    #[must_use]
    pub fn offer(&self) -> SyncOffer {
        SyncOffer {
            conversation_id: self.conversation_id.clone().unwrap_or_default(),
            heads: self.heads(),
            commit_count: self.commits.len(),
        }
    }

    /// Heads in `remote_heads` this DAG does not hold: ask the
    /// remote peer for a page computed from our own offer.
    #[must_use]
    pub fn unknown_heads(&self, remote_heads: &[String]) -> Vec<String> {
        remote_heads
            .iter()
            .filter(|head| !self.commits.contains_key(head.as_str()))
            .cloned()
            .collect()
    }

    /// Page of commits a peer advertising `peer_heads` lacks:
    /// everything held that is not an ancestor-or-self of any
    /// peer head we know, parents first, at most `limit`.
    /// Unknown peer heads are ignored, which can only resend
    /// commits the peer already has — merge is idempotent, so
    /// that is safe. A peer with no heads (late joiner) gets
    /// the whole history, genesis first.
    #[must_use]
    pub fn missing_for(&self, peer_heads: &[String], limit: usize) -> SyncPage {
        let known_heads: Vec<String> = peer_heads
            .iter()
            .filter(|head| self.commits.contains_key(head.as_str()))
            .cloned()
            .collect();
        let peer_has = self.ancestors_of(&known_heads);
        let missing: BTreeSet<String> = self
            .commits
            .keys()
            .filter(|id| !peer_has.contains(id.as_str()))
            .cloned()
            .collect();
        let ordered = self.linearize(&missing);
        let complete = ordered.len() <= limit;
        let commits = ordered
            .into_iter()
            .take(limit)
            .filter_map(|id| self.commits.get(&id).cloned())
            .collect();
        SyncPage { commits, complete }
    }

    /// Ingest a sync page (or any batch) commit by commit.
    /// Never fails as a whole: per-commit outcomes are reported
    /// so one forged commit cannot block honest history.
    pub fn merge_page(
        &mut self,
        page: &[Commit],
        resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> MergeReport {
        let mut report = MergeReport::default();
        for commit in page {
            let id = commit.id();
            match self.insert(commit.clone(), resolve_key) {
                Ok(InsertOutcome::Inserted) => report.inserted += 1,
                Ok(InsertOutcome::Duplicate) => report.duplicates += 1,
                Err(error) => report.rejected.push((id, error)),
            }
        }
        report
    }

    /// Ancestors-or-self of `frontier`, restricted to held
    /// commits.
    fn ancestors_of(&self, frontier: &[String]) -> BTreeSet<String> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = frontier.to_vec();
        while let Some(id) = stack.pop() {
            if seen.insert(id.clone())
                && let Some(commit) = self.commits.get(&id)
            {
                stack.extend(commit.parents.iter().cloned());
            }
        }
        seen.retain(|id| self.commits.contains_key(id));
        seen
    }

    /// Topological order of `subset` (parents outside the
    /// subset count as already emitted), deterministic ties.
    fn linearize(&self, subset: &BTreeSet<String>) -> Vec<String> {
        let mut indegree: HashMap<&str, usize> = HashMap::new();
        let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
        for id in subset {
            let Some(commit) = self.commits.get(id) else {
                continue;
            };
            let mut degree = 0;
            for parent in &commit.parents {
                if subset.contains(parent) {
                    degree += 1;
                    children
                        .entry(parent.as_str())
                        .or_default()
                        .push(id.as_str());
                }
            }
            indegree.insert(id.as_str(), degree);
        }
        // Ready set keyed by the deterministic tie-break.
        let mut ready: BTreeSet<(u64, &str, &str)> = BTreeSet::new();
        for (id, degree) in &indegree {
            if *degree == 0
                && let Some(commit) = self.commits.get(*id)
            {
                ready.insert((commit.lamport, commit.author.as_str(), id));
            }
        }
        let mut ordered = Vec::with_capacity(subset.len());
        while let Some(entry) = ready.pop_first() {
            let id = entry.2;
            ordered.push(id.to_string());
            if let Some(kids) = children.get(id) {
                for kid in kids {
                    if let Some(degree) = indegree.get_mut(kid) {
                        *degree -= 1;
                        if *degree == 0
                            && let Some(commit) = self.commits.get(*kid)
                        {
                            ready.insert((commit.lamport, commit.author.as_str(), kid));
                        }
                    }
                }
            }
        }
        ordered
    }

    /// Fold `subset` in linearized order into state. Commits
    /// were permission-checked at insert; concurrent conflicts
    /// resolve last-in-linearization-wins, identically on all
    /// peers.
    fn project(&self, subset: &BTreeSet<String>) -> DagState {
        let mut state = DagState::default();
        for id in self.linearize(subset) {
            let Some(commit) = self.commits.get(&id) else {
                continue;
            };
            match &commit.event {
                DagEvent::Genesis { title } => {
                    state.title.clone_from(title);
                    state.roles.insert(commit.author.clone(), DagRole::Owner);
                }
                DagEvent::Invite { peer } => {
                    state.roles.insert(peer.clone(), DagRole::Invited);
                }
                DagEvent::Join => {
                    state.roles.insert(commit.author.clone(), DagRole::Member);
                }
                DagEvent::Leave => {
                    state.roles.insert(commit.author.clone(), DagRole::Left);
                }
                DagEvent::Promote { peer } => {
                    state.roles.insert(peer.clone(), DagRole::Admin);
                }
                DagEvent::Demote { peer } => {
                    state.roles.insert(peer.clone(), DagRole::Member);
                }
                DagEvent::Ban { peer } => {
                    state.roles.insert(peer.clone(), DagRole::Banned);
                }
                DagEvent::Unban { peer } => {
                    state.roles.insert(peer.clone(), DagRole::Left);
                }
                DagEvent::TransferOwnership { peer } => {
                    state.roles.insert(commit.author.clone(), DagRole::Admin);
                    state.roles.insert(peer.clone(), DagRole::Owner);
                }
                DagEvent::Message { body } => {
                    state.messages.insert(
                        id.clone(),
                        ProjectedMessage {
                            author: commit.author.clone(),
                            body: body.clone(),
                            edited: false,
                            deleted: false,
                            reactions: BTreeMap::new(),
                            wall_millis: commit.wall_millis,
                        },
                    );
                    state.message_order.push(id);
                }
                DagEvent::Edit { target, body } => {
                    if let Some(message) = state.messages.get_mut(target)
                        && message.author == commit.author
                        && !message.deleted
                    {
                        message.body.clone_from(body);
                        message.edited = true;
                    }
                }
                DagEvent::Delete { target } => {
                    if let Some(message) = state.messages.get_mut(target)
                        && message.author == commit.author
                    {
                        message.body.clear();
                        message.deleted = true;
                        message.reactions.clear();
                    }
                }
                DagEvent::Reaction {
                    target,
                    reaction,
                    add,
                } => {
                    if let Some(message) = state.messages.get_mut(target)
                        && !message.deleted
                    {
                        let authors = message.reactions.entry(reaction.clone()).or_default();
                        if *add {
                            authors.insert(commit.author.clone());
                        } else {
                            authors.remove(&commit.author);
                        }
                        if authors.is_empty() {
                            message.reactions.remove(reaction);
                        }
                    }
                }
            }
        }
        state
    }
}

/// Shape checks that need no DAG state.
fn check_shape(commit: &Commit) -> Result<(), DagError> {
    if !valid_peer_id(&commit.author) {
        return Err(DagError::Malformed("bad author id"));
    }
    if commit.parents.len() > MAX_PARENTS {
        return Err(DagError::Malformed("too many parents"));
    }
    if commit.parents.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(DagError::Malformed("parents not sorted and unique"));
    }
    if commit.parents.iter().any(|parent| !valid_id(parent)) {
        return Err(DagError::Malformed("bad parent id"));
    }
    if !commit.conversation_id.is_empty() && !valid_id(&commit.conversation_id) {
        return Err(DagError::Malformed("bad conversation id"));
    }
    match &commit.event {
        DagEvent::Genesis { title } => {
            if title.is_empty() || title.len() > MAX_TITLE_BYTES {
                return Err(DagError::Malformed("bad title"));
            }
        }
        DagEvent::Invite { peer }
        | DagEvent::Promote { peer }
        | DagEvent::Demote { peer }
        | DagEvent::Ban { peer }
        | DagEvent::Unban { peer }
        | DagEvent::TransferOwnership { peer } => {
            if !valid_peer_id(peer) || *peer == commit.author {
                return Err(DagError::Malformed("bad subject peer"));
            }
        }
        DagEvent::Join | DagEvent::Leave | DagEvent::Delete { .. } => {}
        DagEvent::Message { body } | DagEvent::Edit { body, .. } => {
            if body.is_empty() || body.len() > MAX_BODY_BYTES {
                return Err(DagError::Malformed("bad body"));
            }
        }
        DagEvent::Reaction { reaction, .. } => {
            if reaction.is_empty() || reaction.len() > MAX_REACTION_BYTES {
                return Err(DagError::Malformed("bad reaction"));
            }
        }
    }
    if let DagEvent::Edit { target, .. }
    | DagEvent::Delete { target }
    | DagEvent::Reaction { target, .. } = &commit.event
        && !valid_id(target)
    {
        return Err(DagError::Malformed("bad target id"));
    }
    Ok(())
}

/// Role-at-parents permission check.
fn check_permission(commit: &Commit, parent_state: &DagState) -> Result<(), DagError> {
    let author_role = parent_state.role(&commit.author);
    let deny = |why: &'static str| Err(DagError::NotPermitted(why));
    match &commit.event {
        DagEvent::Genesis { .. } => deny("genesis handled separately"),
        DagEvent::Invite { .. }
        | DagEvent::Join
        | DagEvent::Leave
        | DagEvent::Promote { .. }
        | DagEvent::Demote { .. }
        | DagEvent::Ban { .. }
        | DagEvent::Unban { .. }
        | DagEvent::TransferOwnership { .. } => check_membership_permission(commit, parent_state),
        DagEvent::Message { .. } => {
            if author_role.is_some_and(DagRole::can_post) {
                Ok(())
            } else {
                deny("only members post")
            }
        }
        DagEvent::Edit { target, .. } | DagEvent::Delete { target } => {
            if !author_role.is_some_and(DagRole::can_post) {
                return deny("only members edit or delete");
            }
            let message = ancestor_message(parent_state, target)?;
            if message.author != commit.author {
                return deny("only the author edits or deletes");
            }
            if message.deleted {
                return deny("message already deleted");
            }
            Ok(())
        }
        DagEvent::Reaction { target, .. } => {
            if !author_role.is_some_and(DagRole::can_post) {
                return deny("only members react");
            }
            let message = ancestor_message(parent_state, target)?;
            if message.deleted {
                return deny("cannot react to a deleted message");
            }
            Ok(())
        }
    }
}

/// Membership-event permissions (invite/join/leave/roles).
fn check_membership_permission(commit: &Commit, parent_state: &DagState) -> Result<(), DagError> {
    let author_role = parent_state.role(&commit.author);
    let deny = |why: &'static str| Err(DagError::NotPermitted(why));
    match &commit.event {
        DagEvent::Invite { peer } => {
            if !author_role.is_some_and(DagRole::is_admin_like) {
                return deny("only admins invite");
            }
            match parent_state.role(peer) {
                None | Some(DagRole::Left) => Ok(()),
                Some(DagRole::Banned) => deny("banned peer must be unbanned first"),
                Some(_) => deny("peer already in conversation"),
            }
        }
        DagEvent::Join => {
            if author_role == Some(DagRole::Invited) {
                Ok(())
            } else {
                deny("only an invited peer can join")
            }
        }
        DagEvent::Leave => match author_role {
            Some(DagRole::Admin | DagRole::Member) => Ok(()),
            Some(DagRole::Owner) => deny("owner must transfer ownership first"),
            _ => deny("only a member can leave"),
        },
        DagEvent::Promote { peer } => {
            if author_role != Some(DagRole::Owner) {
                return deny("only the owner promotes");
            }
            if parent_state.role(peer) == Some(DagRole::Member) {
                Ok(())
            } else {
                deny("only a member can be promoted")
            }
        }
        DagEvent::Demote { peer } => {
            if author_role != Some(DagRole::Owner) {
                return deny("only the owner demotes");
            }
            if parent_state.role(peer) == Some(DagRole::Admin) {
                Ok(())
            } else {
                deny("only an admin can be demoted")
            }
        }
        DagEvent::Ban { peer } => {
            if !author_role.is_some_and(DagRole::is_admin_like) {
                return deny("only admins ban");
            }
            match parent_state.role(peer) {
                Some(DagRole::Member | DagRole::Invited | DagRole::Left) => Ok(()),
                Some(DagRole::Admin) if author_role == Some(DagRole::Owner) => Ok(()),
                Some(DagRole::Owner) => deny("the owner cannot be banned"),
                Some(DagRole::Admin) => deny("only the owner bans an admin"),
                Some(DagRole::Banned) => deny("already banned"),
                None => deny("unknown peer"),
            }
        }
        DagEvent::Unban { peer } => {
            if !author_role.is_some_and(DagRole::is_admin_like) {
                return deny("only admins unban");
            }
            if parent_state.role(peer) == Some(DagRole::Banned) {
                Ok(())
            } else {
                deny("peer is not banned")
            }
        }
        DagEvent::TransferOwnership { peer } => {
            if author_role != Some(DagRole::Owner) {
                return deny("only the owner transfers ownership");
            }
            match parent_state.role(peer) {
                Some(DagRole::Admin | DagRole::Member) => Ok(()),
                _ => deny("new owner must be an admin or member"),
            }
        }
        _ => deny("not a membership event"),
    }
}

/// Target must be a message in the commit's ancestry (present
/// in the parent projection), never merely a known id from a
/// fork the author had not seen.
fn ancestor_message<'a>(
    parent_state: &'a DagState,
    target: &str,
) -> Result<&'a ProjectedMessage, DagError> {
    parent_state.messages.get(target).ok_or(DagError::BadTarget)
}

fn valid_peer_id(peer: &str) -> bool {
    !peer.is_empty()
        && peer.len() <= 256
        && !peer.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn valid_id(id: &str) -> bool {
    id.len() == ID_HEX_LEN
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    push_u64(out, field.len() as u64);
    out.extend_from_slice(field);
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn encode_event(event: &DagEvent, out: &mut Vec<u8>) {
    match event {
        DagEvent::Genesis { title } => {
            push_field(out, b"genesis");
            push_field(out, title.as_bytes());
        }
        DagEvent::Invite { peer } => {
            push_field(out, b"invite");
            push_field(out, peer.as_bytes());
        }
        DagEvent::Join => push_field(out, b"join"),
        DagEvent::Leave => push_field(out, b"leave"),
        DagEvent::Promote { peer } => {
            push_field(out, b"promote");
            push_field(out, peer.as_bytes());
        }
        DagEvent::Demote { peer } => {
            push_field(out, b"demote");
            push_field(out, peer.as_bytes());
        }
        DagEvent::Ban { peer } => {
            push_field(out, b"ban");
            push_field(out, peer.as_bytes());
        }
        DagEvent::Unban { peer } => {
            push_field(out, b"unban");
            push_field(out, peer.as_bytes());
        }
        DagEvent::TransferOwnership { peer } => {
            push_field(out, b"transfer_ownership");
            push_field(out, peer.as_bytes());
        }
        DagEvent::Message { body } => {
            push_field(out, b"message");
            push_field(out, body.as_bytes());
        }
        DagEvent::Edit { target, body } => {
            push_field(out, b"edit");
            push_field(out, target.as_bytes());
            push_field(out, body.as_bytes());
        }
        DagEvent::Delete { target } => {
            push_field(out, b"delete");
            push_field(out, target.as_bytes());
        }
        DagEvent::Reaction {
            target,
            reaction,
            add,
        } => {
            push_field(out, b"reaction");
            push_field(out, target.as_bytes());
            push_field(out, reaction.as_bytes());
            push_u64(out, u64::from(*add));
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Peer {
        id: &'static str,
        keypair: HybridSigningKeypair,
    }

    fn peers() -> Vec<Peer> {
        ["owner", "alice", "bob", "mallory"]
            .into_iter()
            .map(|id| Peer {
                id,
                keypair: HybridSigningKeypair::generate(),
            })
            .collect()
    }

    fn resolver(peers: &[Peer]) -> impl Fn(&str) -> Option<HybridVerifyingKey> + '_ {
        move |author: &str| {
            peers
                .iter()
                .find(|peer| peer.id == author)
                .map(|peer| peer.keypair.verifying_key())
        }
    }

    fn keypair<'a>(peers: &'a [Peer], id: &str) -> &'a HybridSigningKeypair {
        &peers.iter().find(|peer| peer.id == id).unwrap().keypair
    }

    /// Sign a commit on the DAG's current heads and insert it.
    fn append(dag: &mut ConversationDag, peers: &[Peer], author: &str, event: DagEvent) -> String {
        let parents = if dag.is_empty() {
            Vec::new()
        } else {
            dag.heads()
        };
        let commit = Commit::sign(
            dag.conversation_id().unwrap_or_default().to_string(),
            parents.clone(),
            author.to_string(),
            dag.next_lamport(&parents),
            1_000,
            event,
            keypair(peers, author),
        );
        let id = commit.id();
        assert_eq!(
            dag.insert(commit, &resolver(peers)),
            Ok(InsertOutcome::Inserted)
        );
        id
    }

    /// Genesis + alice and bob invited and joined.
    fn group() -> (Vec<Peer>, ConversationDag) {
        let peers = peers();
        let mut dag = ConversationDag::new();
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Genesis {
                title: "family".into(),
            },
        );
        for peer in ["alice", "bob"] {
            append(
                &mut dag,
                &peers,
                "owner",
                DagEvent::Invite { peer: peer.into() },
            );
            append(&mut dag, &peers, peer, DagEvent::Join);
        }
        (peers, dag)
    }

    fn signed_on(
        dag: &ConversationDag,
        peers: &[Peer],
        author: &str,
        parents: &[String],
        event: DagEvent,
    ) -> Commit {
        Commit::sign(
            dag.conversation_id().unwrap_or_default().to_string(),
            parents.to_vec(),
            author.to_string(),
            dag.next_lamport(parents),
            2_000,
            event,
            keypair(peers, author),
        )
    }

    #[test]
    fn genesis_id_is_conversation_id_and_roles_project() {
        let (_peers, dag) = group();
        let genesis = dag.linearized()[0];
        assert_eq!(dag.conversation_id(), Some(genesis.id().as_str()));
        let state = dag.state();
        assert_eq!(state.title, "family");
        assert_eq!(state.role("owner"), Some(DagRole::Owner));
        assert_eq!(state.role("alice"), Some(DagRole::Member));
        assert_eq!(dag.heads().len(), 1);
    }

    #[test]
    fn concurrent_posts_converge_regardless_of_arrival_order() {
        let (peers, mut dag) = group();
        let base = dag.heads();
        let alice_msg = signed_on(
            &dag,
            &peers,
            "alice",
            &base,
            DagEvent::Message { body: "hi".into() },
        );
        let bob_msg = signed_on(
            &dag,
            &peers,
            "bob",
            &base,
            DagEvent::Message {
                body: "hello".into(),
            },
        );
        // Two replicas receive the fork in opposite orders.
        let mut replica = dag.clone();
        assert!(dag.insert(alice_msg.clone(), &resolver(&peers)).is_ok());
        assert!(dag.insert(bob_msg.clone(), &resolver(&peers)).is_ok());
        assert!(replica.insert(bob_msg, &resolver(&peers)).is_ok());
        assert!(replica.insert(alice_msg, &resolver(&peers)).is_ok());
        assert_eq!(dag.heads().len(), 2, "fork has two heads");
        let order = |d: &ConversationDag| d.linearized().iter().map(|c| c.id()).collect::<Vec<_>>();
        assert_eq!(order(&dag), order(&replica));
        assert_eq!(dag.state(), replica.state());
        // Next append merges the fork by naming both heads.
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Message {
                body: "merged".into(),
            },
        );
        assert_eq!(dag.heads().len(), 1);
        assert_eq!(dag.state().message_order.len(), 3);
    }

    #[test]
    fn invited_cannot_post_and_unknown_author_rejected() {
        let peers = peers();
        let mut dag = ConversationDag::new();
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Genesis { title: "g".into() },
        );
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Invite {
                peer: "alice".into(),
            },
        );
        let early = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Message {
                body: "too soon".into(),
            },
        );
        assert!(matches!(
            dag.insert(early, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        // Mallory was never invited and is not in the resolver
        // subset we present: unknown authors inject nothing.
        let forged = signed_on(
            &dag,
            &peers,
            "mallory",
            &dag.heads(),
            DagEvent::Message { body: "x".into() },
        );
        let known = &peers[..3];
        assert_eq!(
            dag.insert(forged, &resolver(known)),
            Err(DagError::UnknownAuthor)
        );
    }

    #[test]
    fn ban_applies_causally_not_retroactively() {
        let (peers, mut dag) = group();
        let base = dag.heads();
        // Alice posts concurrently with owner's ban of alice:
        // neither commit's parents include the other.
        let concurrent_post = signed_on(
            &dag,
            &peers,
            "alice",
            &base,
            DagEvent::Message {
                body: "before ban".into(),
            },
        );
        let ban = signed_on(
            &dag,
            &peers,
            "owner",
            &base,
            DagEvent::Ban {
                peer: "alice".into(),
            },
        );
        assert!(dag.insert(ban, &resolver(&peers)).is_ok());
        // Valid history even though alice is now banned locally:
        // at its parents she was a member.
        assert!(dag.insert(concurrent_post, &resolver(&peers)).is_ok());
        assert_eq!(dag.state().role("alice"), Some(DagRole::Banned));
        // But a post whose parents include the ban is rejected.
        let after = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Message {
                body: "after ban".into(),
            },
        );
        assert!(matches!(
            dag.insert(after, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        // Unban -> Left; re-invite + join restores posting.
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Unban {
                peer: "alice".into(),
            },
        );
        assert_eq!(dag.state().role("alice"), Some(DagRole::Left));
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Invite {
                peer: "alice".into(),
            },
        );
        append(&mut dag, &peers, "alice", DagEvent::Join);
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Message {
                body: "back".into(),
            },
        );
    }

    #[test]
    fn edits_reactions_deletes_are_anchored_commits() {
        let (peers, mut dag) = group();
        let message = append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Message {
                body: "frist".into(),
            },
        );
        // Bob cannot edit alice's message.
        let hostile = signed_on(
            &dag,
            &peers,
            "bob",
            &dag.heads(),
            DagEvent::Edit {
                target: message.clone(),
                body: "hacked".into(),
            },
        );
        assert!(matches!(
            dag.insert(hostile, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Edit {
                target: message.clone(),
                body: "first".into(),
            },
        );
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Reaction {
                target: message.clone(),
                reaction: "👍".into(),
                add: true,
            },
        );
        let state = dag.state();
        let projected = &state.messages[&message];
        assert_eq!(projected.body, "first");
        assert!(projected.edited);
        assert!(projected.reactions["👍"].contains("bob"));
        // Reaction removal and delete tombstone.
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Reaction {
                target: message.clone(),
                reaction: "👍".into(),
                add: false,
            },
        );
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Delete {
                target: message.clone(),
            },
        );
        let state = dag.state();
        assert!(state.messages[&message].deleted);
        assert_eq!(state.messages[&message].body, "");
        assert!(state.messages[&message].reactions.is_empty());
    }

    #[test]
    fn tampering_and_lamport_inflation_rejected() {
        let (peers, mut dag) = group();
        let mut commit = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Message {
                body: "real".into(),
            },
        );
        commit.event = DagEvent::Message {
            body: "tampered".into(),
        };
        assert_eq!(
            dag.insert(commit, &resolver(&peers)),
            Err(DagError::BadSignature)
        );
        let parents = dag.heads();
        let inflated = Commit::sign(
            dag.conversation_id().unwrap().to_string(),
            parents,
            "alice".into(),
            9_999,
            2_000,
            DagEvent::Message { body: "x".into() },
            keypair(&peers, "alice"),
        );
        assert_eq!(
            dag.insert(inflated, &resolver(&peers)),
            Err(DagError::BadLamport)
        );
        // Unknown parent is the one curable rejection.
        let orphan = Commit::sign(
            dag.conversation_id().unwrap().to_string(),
            vec!["0".repeat(ID_HEX_LEN)],
            "alice".into(),
            1,
            2_000,
            DagEvent::Message { body: "x".into() },
            keypair(&peers, "alice"),
        );
        assert!(matches!(
            dag.insert(orphan, &resolver(&peers)),
            Err(DagError::UnknownParent(_))
        ));
    }

    #[test]
    fn sync_pages_clone_and_catch_up() {
        let (peers, mut dag) = group();
        for index in 0..5 {
            append(
                &mut dag,
                &peers,
                "alice",
                DagEvent::Message {
                    body: format!("m{index}"),
                },
            );
        }
        // Late joiner clones from empty heads, two per page.
        let mut clone = ConversationDag::new();
        loop {
            let page = dag.missing_for(&clone.offer().heads, 2);
            let report = clone.merge_page(&page.commits, &resolver(&peers));
            assert!(report.rejected.is_empty(), "{:?}", report.rejected);
            if page.complete {
                break;
            }
        }
        assert_eq!(clone.state(), dag.state());
        assert_eq!(clone.offer(), dag.offer());
        // Re-sync is a no-op; unknown heads are reported.
        let page = dag.missing_for(&clone.offer().heads, 100);
        assert!(page.commits.is_empty() && page.complete);
        assert_eq!(
            clone.unknown_heads(&["f".repeat(ID_HEX_LEN)]),
            vec!["f".repeat(ID_HEX_LEN)]
        );
        // Catch-up sends only the new suffix.
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Message { body: "new".into() },
        );
        let page = dag.missing_for(&clone.offer().heads, 100);
        assert_eq!(page.commits.len(), 1);
        let report = clone.merge_page(&page.commits, &resolver(&peers));
        assert_eq!(report.inserted, 1);
        assert_eq!(clone.state(), dag.state());
        // Duplicate page merges idempotently.
        let report = clone.merge_page(&page.commits, &resolver(&peers));
        assert_eq!(report.duplicates, 1);
    }

    #[test]
    fn owner_transfer_and_admin_limits() {
        let (peers, mut dag) = group();
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Promote {
                peer: "alice".into(),
            },
        );
        // Admin alice can ban member bob but not demote anyone.
        let demote = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Demote { peer: "bob".into() },
        );
        assert!(matches!(
            dag.insert(demote, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::TransferOwnership {
                peer: "alice".into(),
            },
        );
        let state = dag.state();
        assert_eq!(state.role("alice"), Some(DagRole::Owner));
        assert_eq!(state.role("owner"), Some(DagRole::Admin));
        // Former owner may now leave; new owner may not.
        append(&mut dag, &peers, "owner", DagEvent::Leave);
        let owner_leave = signed_on(&dag, &peers, "alice", &dag.heads(), DagEvent::Leave);
        assert!(matches!(
            dag.insert(owner_leave, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
    }
}
