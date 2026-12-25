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
//! slice3: persistence (store tables), swarm transport and app
//! dual-write wiring now exist. The live group fan-out stays
//! authoritative for *delivery* until two-device proof; the DAG
//! is authoritative for history it can prove (materialising
//! messages a replica missed live, tombstones, and large-body
//! hash references — see `group_dag_app::reconcile_history`). It does not replace
//! the group key — commit bodies
//! here are plaintext inside whatever encrypted channel carries
//! them (the existing group-key fan-out or a 1:1 ratchet), and
//! key rotation on membership change remains `group.rs`'s job,
//! deriving the usable epoch key via [`derive_epoch_key`]
//! under the post-change [`ConversationDag::epoch_binding`]
//! when the DAG is held (legacy raw-key otherwise).
//! Concurrent membership changes that conflict (promote vs ban
//! of the same peer from the same parents) both validate; the
//! projection applies them in linearization order, last wins,
//! identically everywhere — convergence, not intent recovery.
//! Signed checkpoints allow local pruning of covered ancestry;
//! a pruned replica rejects concurrent commits whose parents it
//! pruned (`UnknownParent`) rather than guessing their context.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aether_crypto::sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use serde::{Deserialize, Serialize};

/// Most parents one commit may name (a merge of many forks).
/// Flow-control bound, not a member cap: extra heads are merged
/// by a following commit.
pub const MAX_PARENTS: usize = 16;
/// Largest message/edit body carried in one commit.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// slice3 completion: largest body a hash-reference commit
/// ([`DagEvent::MessageRef`]) may claim. The body itself
/// travels the live fan-out / store; the commit only anchors
/// its BLAKE3 hash + length, so history proves exactly which
/// large body was posted without bloating every sync page.
pub const MAX_REFERENCED_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// slice3 completion: signed reference to a message body too
/// large to carry inline in a commit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BodyRef {
    /// BLAKE3 hex of the exact body bytes.
    pub blake3_hex: String,
    /// Body length in bytes (> [`MAX_BODY_BYTES`]).
    pub body_len: u64,
}

/// slice3 completion: reference for `body` (hash + length).
#[must_use]
pub fn body_ref_for(body: &str) -> BodyRef {
    BodyRef {
        blake3_hex: blake3::hash(body.as_bytes()).to_hex().to_string(),
        body_len: body.len() as u64,
    }
}

/// slice3 completion: whether `body` is exactly the body a
/// hash-reference commit anchors. A live copy failing this
/// check was altered after posting (or is not that message).
#[must_use]
pub fn verify_body_ref(body: &str, reference: &BodyRef) -> bool {
    body.len() as u64 == reference.body_len
        && blake3::hash(body.as_bytes()).to_hex().to_string() == reference.blake3_hex
}
/// Largest reaction string (one grapheme cluster plus joiners).
pub const MAX_REACTION_BYTES: usize = 64;
/// Largest conversation title in the genesis commit.
pub const MAX_TITLE_BYTES: usize = 256;
/// Hex length of a commit / conversation id (BLAKE3-256).
pub const ID_HEX_LEN: usize = 64;
// slice3 bounds for the new event kinds.
/// Largest file name / mime string in a file event.
pub const MAX_FILE_FIELD_BYTES: usize = 512;
/// Largest profile display name.
pub const MAX_PROFILE_NAME_BYTES: usize = 128;
/// Largest checkpoint snapshot JSON (a huge roster/history
/// checkpoint is refused rather than bloating every sync page).
pub const MAX_CHECKPOINT_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
/// Most participants named in one call-history event.
pub const MAX_CALL_PARTICIPANTS: usize = 256;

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

// slice3: conversation modes + the permission table carried in
// genesis. The mode picks defaults; the table is what permission
// checks actually read, so a genesis can tighten/loosen a mode
// deterministically for every replica.

/// Conversation shape chosen at genesis.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationMode {
    /// Exactly two posting members; creator invites the other.
    OneToOne,
    /// Only owner/admins invite (the legacy group behaviour).
    #[default]
    AdminInvites,
    /// Any member may invite.
    MemberInvites,
    /// Anyone not banned may join without an invite; bans are
    /// by admin vote so one admin cannot purge a public room.
    Public,
    /// Broadcast feed: anyone may join, only admins post.
    Feed,
    /// Shared document: members post/edit and may rename.
    Document,
}

impl ConversationMode {
    /// Default permission table for this mode.
    #[must_use]
    pub const fn default_permissions(self) -> PermissionTable {
        match self {
            Self::OneToOne => PermissionTable {
                invite: InvitePolicy::Admins,
                post: PostPolicy::Members,
                ban: BanPolicy::OwnerOnly,
            },
            Self::AdminInvites | Self::Document => PermissionTable {
                invite: InvitePolicy::Admins,
                post: PostPolicy::Members,
                ban: BanPolicy::AdminDirect,
            },
            Self::MemberInvites => PermissionTable {
                invite: InvitePolicy::Members,
                post: PostPolicy::Members,
                ban: BanPolicy::AdminDirect,
            },
            Self::Public => PermissionTable {
                invite: InvitePolicy::Anyone,
                post: PostPolicy::Members,
                ban: BanPolicy::AdminVote,
            },
            Self::Feed => PermissionTable {
                invite: InvitePolicy::Anyone,
                post: PostPolicy::Admins,
                ban: BanPolicy::AdminDirect,
            },
        }
    }

    /// Stable wire/UI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OneToOne => "one_to_one",
            Self::AdminInvites => "admin_invites",
            Self::MemberInvites => "member_invites",
            Self::Public => "public",
            Self::Feed => "feed",
            Self::Document => "document",
        }
    }
}

/// Who may invite (and, for `Anyone`, join uninvited).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitePolicy {
    /// Owner/admins only.
    #[default]
    Admins,
    /// Any posting member.
    Members,
    /// Open join (public/feed); invites also open.
    Anyone,
}

impl InvitePolicy {
    /// Stable code signed into the genesis commit. Explicit so
    /// reordering variants can never change signed bytes; the
    /// values match the original discriminant encoding.
    const fn code(self) -> u64 {
        match self {
            Self::Admins => 0,
            Self::Members => 1,
            Self::Anyone => 2,
        }
    }
}

/// Who may post messages/files.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PostPolicy {
    /// Owner/admins/members.
    #[default]
    Members,
    /// Owner/admins only (feed).
    Admins,
}

impl PostPolicy {
    /// Stable code signed into the genesis commit (see
    /// `InvitePolicy::code`).
    const fn code(self) -> u64 {
        match self {
            Self::Members => 0,
            Self::Admins => 1,
        }
    }
}

/// How bans/unbans take effect.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BanPolicy {
    /// An admin ban commit applies at once (legacy).
    #[default]
    AdminDirect,
    /// Only a >50%-of-admins vote applies; direct ban commits
    /// are refused.
    AdminVote,
    /// Only the owner bans directly.
    OwnerOnly,
}

impl BanPolicy {
    /// Stable code signed into the genesis commit (see
    /// `InvitePolicy::code`).
    const fn code(self) -> u64 {
        match self {
            Self::AdminDirect => 0,
            Self::AdminVote => 1,
            Self::OwnerOnly => 2,
        }
    }
}

/// Permission table fixed in genesis; every replica enforces
/// the same table from the same commit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PermissionTable {
    /// Invite/join policy.
    pub invite: InvitePolicy,
    /// Posting policy.
    pub post: PostPolicy,
    /// Ban/unban policy.
    pub ban: BanPolicy,
}

impl Default for PermissionTable {
    fn default() -> Self {
        ConversationMode::AdminInvites.default_permissions()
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
        /// slice3: conversation mode (defaults preserve the
        /// legacy admin-invites group for old genesis commits).
        #[serde(default)]
        mode: ConversationMode,
        /// slice3: permission table enforced by all replicas.
        #[serde(default)]
        permissions: PermissionTable,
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
        /// slice3: reply anchor — target message commit id,
        /// required to be in this commit's ancestry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// slice3 completion: a message whose body exceeds
    /// [`MAX_BODY_BYTES`], committed by hash reference. The
    /// body travels the live path; replicas holding it verify
    /// it with [`verify_body_ref`], replicas without it hold
    /// the signed proof of what was posted (never a guess).
    MessageRef {
        /// Hash + length of the exact body.
        body_ref: BodyRef,
        /// Reply anchor, as on `Message`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// slice3: a file shared into the conversation. Bytes move
    /// over the existing media path; the DAG anchors the
    /// content hash so history proves which file was shared.
    File {
        /// Display file name.
        name: String,
        /// MIME type.
        mime: String,
        /// Size in bytes.
        size_bytes: u64,
        /// BLAKE3 hex of the file bytes.
        blake3_hex: String,
        /// Reply anchor, as on `Message`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// slice3: a finished call, recorded in history by a
    /// participant so every replica shows the same call log.
    CallHistory {
        /// `"audio"`, `"video"` or `"group"`.
        call_kind: String,
        /// Duration in seconds (0 = missed/declined).
        duration_secs: u64,
        /// Participant peer ids (bounded).
        participants: Vec<String>,
    },
    /// slice3: author sets their display name in this
    /// conversation.
    Profile {
        /// New display name.
        name: String,
    },
    /// slice3: rename the conversation.
    Rename {
        /// New title.
        title: String,
    },
    /// slice3: admin vote to ban `peer`; applies in the
    /// projection once >50% of admin-like peers have voted.
    VoteBan {
        /// Peer proposed for banning.
        peer: String,
    },
    /// slice3: admin vote to unban `peer` (>50% of admins).
    VoteUnban {
        /// Peer proposed for unbanning.
        peer: String,
    },
    /// slice3: revoke one device of `peer` (self, or admin
    /// revoking a member's device). Commits authored from a
    /// device revoked at their parents are rejected.
    RevokeDevice {
        /// Identity owning the device.
        peer: String,
        /// Device id being revoked.
        device: String,
    },
    /// slice3: signed state checkpoint. `snapshot` is the
    /// projection of this commit's parents and `state_hash`
    /// its hash; verifiers with the ancestry recompute both,
    /// a pruned/cloning replica adopts the snapshot as its
    /// root state (signer must be admin-like in the snapshot).
    Checkpoint {
        /// Projected state at the parents.
        snapshot: Box<DagState>,
        /// Hex BLAKE3 of the canonical snapshot JSON.
        state_hash: String,
        /// Commits covered by the snapshot.
        covered_count: u64,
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
    /// slice3: authoring device id (endpoint id). Empty on
    /// pre-slice3 commits. A commit whose device was revoked
    /// at its parents is rejected whoever relays it.
    #[serde(default)]
    pub device_id: String,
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
        push_field(&mut out, self.device_id.as_bytes());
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
        parents: Vec<String>,
        author: String,
        lamport: u64,
        wall_millis: u64,
        event: DagEvent,
        keypair: &HybridSigningKeypair,
    ) -> Self {
        Self::sign_by(
            conversation_id,
            parents,
            author,
            String::new(),
            lamport,
            wall_millis,
            event,
            &|bytes| keypair.sign(bytes),
        )
    }

    /// slice3: sign with an explicit authoring device id.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_device(
        conversation_id: String,
        parents: Vec<String>,
        author: String,
        device_id: String,
        lamport: u64,
        wall_millis: u64,
        event: DagEvent,
        keypair: &HybridSigningKeypair,
    ) -> Self {
        Self::sign_by(
            conversation_id,
            parents,
            author,
            device_id,
            lamport,
            wall_millis,
            event,
            &|bytes| keypair.sign(bytes),
        )
    }

    /// slice3: sign via a closure, so the app can sign with its
    /// `Identity` without the signing keypair ever leaving the
    /// crypto crate.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn sign_by(
        conversation_id: String,
        mut parents: Vec<String>,
        author: String,
        device_id: String,
        lamport: u64,
        wall_millis: u64,
        event: DagEvent,
        sign: &dyn Fn(&[u8]) -> HybridSignature,
    ) -> Self {
        parents.sort();
        parents.dedup();
        let mut commit = Self {
            conversation_id,
            parents,
            author,
            device_id,
            lamport,
            wall_millis,
            event,
            signature: String::new(),
        };
        let signature = sign(&commit.signing_bytes());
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
    /// Current text (empty once deleted, and empty for a
    /// hash-referenced large body — see `body_ref`).
    pub body: String,
    /// slice3 completion: set when the body is carried by
    /// reference ([`DagEvent::MessageRef`]); cleared by an
    /// inline edit or a delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_ref: Option<BodyRef>,
    /// Whether any edit commit has applied.
    pub edited: bool,
    /// Whether a delete tombstone has applied.
    pub deleted: bool,
    /// Reaction string -> authors currently reacting with it.
    pub reactions: BTreeMap<String, BTreeSet<String>>,
    /// slice3: reply anchor commit id, if this was a reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Author wall clock of the original message.
    pub wall_millis: u64,
}

/// Conversation state projected from a commit set. Identical
/// for every peer holding the same set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DagState {
    /// Title from the genesis commit (renames update it).
    pub title: String,
    /// Role per known peer.
    pub roles: BTreeMap<String, DagRole>,
    /// Messages by commit id.
    pub messages: BTreeMap<String, ProjectedMessage>,
    /// Message ids in deterministic display order.
    pub message_order: Vec<String>,
    /// slice3: mode from genesis.
    #[serde(default)]
    pub mode: ConversationMode,
    /// slice3: permission table from genesis.
    #[serde(default)]
    pub permissions: PermissionTable,
    /// slice3: per-peer display names set by profile events.
    #[serde(default)]
    pub profiles: BTreeMap<String, String>,
    /// slice3: shared files in display order.
    #[serde(default)]
    pub files: Vec<ProjectedFile>,
    /// slice3: call-history entries in display order.
    #[serde(default)]
    pub call_history: Vec<ProjectedCall>,
    /// slice3: open ban votes, target -> admin voters.
    #[serde(default)]
    pub ban_votes: BTreeMap<String, BTreeSet<String>>,
    /// slice3: open unban votes, target -> admin voters.
    #[serde(default)]
    pub unban_votes: BTreeMap<String, BTreeSet<String>>,
    /// slice3: revoked `(peer, device)` pairs.
    #[serde(default)]
    pub revoked_devices: BTreeSet<(String, String)>,
    /// slice3: latest checkpoint commit id applied/seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint: Option<String>,
}

/// slice3: one shared file as projected.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProjectedFile {
    /// File commit id.
    pub commit_id: String,
    /// Author peer id.
    pub author: String,
    /// Display name.
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// BLAKE3 hex of the bytes.
    pub blake3_hex: String,
    /// Reply anchor, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Author wall clock.
    pub wall_millis: u64,
}

/// slice3: one call-history entry as projected.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProjectedCall {
    /// Call-history commit id.
    pub commit_id: String,
    /// Recording author peer id.
    pub author: String,
    /// `"audio"` / `"video"` / `"group"`.
    pub call_kind: String,
    /// Duration seconds (0 = missed/declined).
    pub duration_secs: u64,
    /// Participant peer ids.
    pub participants: Vec<String>,
    /// Author wall clock.
    pub wall_millis: u64,
}

impl DagState {
    /// Role of `peer`, if known.
    #[must_use]
    pub fn role(&self, peer: &str) -> Option<DagRole> {
        self.roles.get(peer).copied()
    }

    /// slice3: admin-like peers (owner + admins), sorted.
    #[must_use]
    pub fn admins(&self) -> Vec<String> {
        self.roles
            .iter()
            .filter(|(_, role)| role.is_admin_like())
            .map(|(peer, _)| peer.clone())
            .collect()
    }

    /// slice3: votes needed to ban/unban: strictly more than
    /// half of the current admin-like set.
    #[must_use]
    pub fn vote_threshold(&self) -> usize {
        self.admins().len() / 2 + 1
    }

    /// slice3: whether `device` of `peer` is revoked here.
    #[must_use]
    pub fn device_revoked(&self, peer: &str, device: &str) -> bool {
        !device.is_empty()
            && self
                .revoked_devices
                .contains(&(peer.to_string(), device.to_string()))
    }
}

/// slice3: canonical hash of a projected state (checkpoint
/// binding). `BTree` collections + deterministic vec order make
/// the JSON canonical for equal states.
#[must_use]
pub fn state_hash(state: &DagState) -> String {
    let json = serde_json::to_vec(state).unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aether dag state v1");
    hasher.update(&json);
    hasher.finalize().to_hex().to_string()
}

/// slice3: derive the group-key epoch key bound to DAG
/// membership ancestry. Live path: the group secret stays
/// randomly generated and distributed per member
/// (`group.rs`); when the DAG binding is available at
/// creation/rotation the usable epoch key is this
/// derivation under the post-membership-change binding,
/// pinned for the epoch, and capable members receive
/// secret + binding and derive it themselves while legacy
/// members receive the usable key raw (mixed-version,
/// same epoch key). With no DAG cloned yet the epoch
/// stays legacy raw-key. This binds each bound epoch's
/// usable key to the exact membership history, so two
/// forks with different membership derive different epoch
/// keys even from the same distributed secret, and a
/// member removed in the ancestry cannot derive the
/// post-removal epoch key from a stale secret alone...
/// (they would still need the new secret, which rotation
/// withholds — defence in depth, not a replacement for
/// rotation.)
#[must_use]
pub fn derive_epoch_key(
    group_secret: &[u8; 32],
    conversation_id: &str,
    epoch_binding: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(group_secret);
    hasher.update(b"aether dag epoch key v1");
    hasher.update(conversation_id.as_bytes());
    hasher.update(epoch_binding);
    *hasher.finalize().as_bytes()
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
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct ConversationDag {
    conversation_id: Option<String>,
    commits: BTreeMap<String, Commit>,
    /// slice3: incremental-projection cache. Valid only while
    /// `cached_heads == heads()`; maintained by `insert` when a
    /// commit lands directly on the current heads (the common
    /// append and linear sync-page case), so merging a page is
    /// O(page) projections of one event each instead of
    /// re-projecting the whole ancestry per commit. Fork inserts
    /// invalidate it and fall back to ancestor projection.
    #[serde(skip)]
    cached_state: Option<DagState>,
    #[serde(skip)]
    cached_heads: Vec<String>,
    /// slice3: incrementally maintained head set (empty means
    /// "rebuild from commits", e.g. after deserialisation).
    #[serde(skip)]
    heads_set: BTreeSet<String>,
}

// slice3: caches are derived state; equality is commit-set
// equality, so a warm and a cold replica compare equal.
impl PartialEq for ConversationDag {
    fn eq(&self, other: &Self) -> bool {
        self.conversation_id == other.conversation_id && self.commits == other.commits
    }
}
impl Eq for ConversationDag {}
impl std::fmt::Debug for ConversationDag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationDag")
            .field("conversation_id", &self.conversation_id)
            .field("commits", &self.commits.len())
            .finish_non_exhaustive()
    }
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
        if !self.heads_set.is_empty() || self.commits.is_empty() {
            return self.heads_set.iter().cloned().collect();
        }
        // Cold cache (just deserialised): compute from scratch.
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

    /// slice3: rebuild the head-set cache if cold.
    fn ensure_heads(&mut self) {
        if self.heads_set.is_empty() && !self.commits.is_empty() {
            self.heads_set = self.heads().into_iter().collect();
        }
    }

    /// slice3: record a freshly inserted commit in the caches.
    /// `parent_state` is the projection at the commit's parents
    /// when the caller already computed it for validation.
    fn note_inserted(&mut self, id: &str, commit: &Commit, parent_state: Option<DagState>) {
        self.ensure_heads();
        let was_heads = commit.parents.iter().collect::<Vec<_>>()
            == self.heads_set.iter().collect::<Vec<_>>()
            || (self.heads_set.is_empty() && commit.parents.is_empty());
        for parent in &commit.parents {
            self.heads_set.remove(parent);
        }
        self.heads_set.insert(id.to_string());
        if was_heads {
            // Incremental projection: apply just this event to
            // the parent state (checkpoint snapshot adoption is
            // a no-op here: ancestry is present by construction).
            let mut state = parent_state.unwrap_or_default();
            // Real flag, not hardcoded: ancestry is present iff
            // a named parent is held (checkpoint snapshot
            // adoption only happens when it is absent).
            let ancestry_present = commit
                .parents
                .iter()
                .any(|parent| self.commits.contains_key(parent));
            apply_event(&mut state, id, commit, ancestry_present);
            self.cached_heads = self.heads_set.iter().cloned().collect();
            self.cached_state = Some(state);
        } else {
            self.cached_state = None;
            self.cached_heads.clear();
        }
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
        // No trust anchor supplied: checkpoint-root adoption is
        // refused (see `insert_with_trust`).
        self.insert_with_trust(commit, resolve_key, &BTreeSet::new())
    }

    /// Insert with a caller-supplied checkpoint trust anchor:
    /// peer ids the caller verified *outside* any snapshot
    /// (e.g. the group owner/admins from the gated group-key
    /// frame) as entitled to sign a checkpoint that seeds an
    /// empty (pruned/cloning) DAG. Without this, a forged
    /// checkpoint could self-certify its signer as owner of a
    /// fabricated roster — the snapshot claiming the signer is
    /// admin proves nothing on its own.
    ///
    /// # Errors
    /// See [`DagError`]; the DAG is unchanged on error.
    #[expect(clippy::too_many_lines)]
    pub fn insert_with_trust(
        &mut self,
        commit: Commit,
        resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
        trusted_checkpoint_signers: &BTreeSet<String>,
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
            self.note_inserted(&id, &commit, None);
            self.commits.insert(id, commit);
            return Ok(InsertOutcome::Inserted);
        }

        // slice3: checkpoint root — a pruned/cloning replica
        // with no commits adopts a signed checkpoint as its
        // root. The signer must be admin-like in the snapshot
        // and the snapshot must hash to the committed hash.
        // This is the one place history is adopted without its
        // ancestry; it is exactly as trustworthy as the admin
        // signature, which is why checkpoints are admin-only.
        if self.commits.is_empty()
            && let DagEvent::Checkpoint {
                snapshot,
                state_hash: hash,
                ..
            } = &commit.event
        {
            if !valid_id(&commit.conversation_id) {
                return Err(DagError::WrongConversation);
            }
            if *hash != state_hash(snapshot) {
                return Err(DagError::Malformed("checkpoint snapshot hash mismatch"));
            }
            if !snapshot
                .role(&commit.author)
                .is_some_and(DagRole::is_admin_like)
            {
                return Err(DagError::NotPermitted(
                    "checkpoint signer is not an admin in its snapshot",
                ));
            }
            // P0-4: the snapshot cannot certify its own signer.
            // The caller must independently trust this signer as
            // an owner/admin of the conversation.
            if !trusted_checkpoint_signers.contains(&commit.author) {
                return Err(DagError::NotPermitted(
                    "checkpoint signer not in caller-supplied trust anchor",
                ));
            }
            self.conversation_id = Some(commit.conversation_id.clone());
            self.note_inserted(&id, &commit, None);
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
        // slice3 bounded insert: a commit landing exactly on
        // the current heads validates against the cached
        // projection instead of re-projecting all ancestry.
        self.ensure_heads();
        let on_heads =
            commit.parents.iter().collect::<Vec<_>>() == self.heads_set.iter().collect::<Vec<_>>();
        let parent_state = if on_heads {
            self.state()
        } else {
            self.project(&self.ancestors_of(&commit.parents))
        };
        // slice3: a device revoked at the parents cannot author,
        // whoever relays the commit and whenever it arrives.
        if parent_state.device_revoked(&commit.author, &commit.device_id) {
            return Err(DagError::NotPermitted("authoring device is revoked"));
        }
        // P1-6: once any device of the author is revoked at the
        // parents, an empty device id no longer bypasses the
        // check — post-revocation commits must name their device.
        if commit.device_id.is_empty()
            && parent_state
                .revoked_devices
                .iter()
                .any(|(peer, _)| peer == &commit.author)
        {
            return Err(DagError::NotPermitted(
                "device id required after a device revocation",
            ));
        }
        check_permission(&commit, &parent_state)?;
        if let DagEvent::Checkpoint {
            snapshot,
            state_hash: hash,
            covered_count,
        } = &commit.event
        {
            // With ancestry present the snapshot is verified
            // exactly, never trusted.
            if *hash != state_hash(snapshot) || *hash != state_hash(&parent_state) {
                return Err(DagError::Malformed("checkpoint snapshot hash mismatch"));
            }
            let covered = self.ancestors_of(&commit.parents).len();
            if *covered_count != u64::try_from(covered).unwrap_or(u64::MAX) {
                return Err(DagError::Malformed("checkpoint covered count mismatch"));
            }
        }
        self.note_inserted(&id, &commit, Some(parent_state));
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
        // slice3: warm incremental cache (heads unchanged since
        // it was built) — clone instead of re-projecting.
        if let Some(state) = &self.cached_state
            && self.cached_heads == self.heads()
        {
            return state.clone();
        }
        let all: BTreeSet<String> = self.commits.keys().cloned().collect();
        self.project(&all)
    }

    /// slice3 completion: total history length including
    /// ancestry covered by the latest checkpoint, so the UI
    /// history count does not shrink when covered commits are
    /// pruned locally. Without a checkpoint this is `len()`;
    /// with one it is the checkpoint's covered count plus the
    /// checkpoint and every held descendant of it. (Commits
    /// kept only as parents of kept commits after pruning are
    /// already inside the covered count, never double-counted
    /// unless they also descend from the checkpoint.)
    #[must_use]
    pub fn history_count(&self) -> usize {
        let Some((checkpoint_id, covered)) = self
            .commits
            .iter()
            .filter_map(|(id, commit)| match &commit.event {
                DagEvent::Checkpoint { covered_count, .. } => Some((id.clone(), *covered_count)),
                _ => None,
            })
            .max_by_key(|(_, covered)| *covered)
        else {
            return self.commits.len();
        };
        // Checkpoint + descendants via one children BFS.
        let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
        for (id, commit) in &self.commits {
            for parent in &commit.parents {
                children
                    .entry(parent.as_str())
                    .or_default()
                    .push(id.as_str());
            }
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut stack = vec![checkpoint_id.as_str()];
        while let Some(id) = stack.pop() {
            if seen.insert(id)
                && let Some(kids) = children.get(id)
            {
                stack.extend(kids.iter().copied());
            }
        }
        let descendants = seen.len();
        usize::try_from(covered)
            .unwrap_or(usize::MAX)
            .saturating_add(descendants)
    }

    /// slice3: membership-ancestry epoch binding over everything
    /// held: `(membership_commit_count, binding_hash)`. The
    /// hash chains every membership-changing commit id in
    /// deterministic linearization order, so replicas with the
    /// same membership history derive the same binding (and,
    /// via [`derive_epoch_key`], the same epoch key), while any
    /// join/leave/ban/unban/promote/demote/transfer/revoke
    /// changes it. Message-only history does not.
    #[must_use]
    pub fn epoch_binding(&self) -> (u64, [u8; 32]) {
        let all: BTreeSet<String> = self.commits.keys().cloned().collect();
        self.epoch_binding_of(&all)
    }

    fn epoch_binding_of(&self, subset: &BTreeSet<String>) -> (u64, [u8; 32]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aether dag membership ancestry v1");
        hasher.update(
            self.conversation_id
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        );
        let mut count = 0u64;
        for id in self.linearize(subset) {
            let Some(commit) = self.commits.get(&id) else {
                continue;
            };
            if is_membership_event(&commit.event) {
                count += 1;
                hasher.update(id.as_bytes());
            }
        }
        (count, *hasher.finalize().as_bytes())
    }

    /// slice3: build a signed checkpoint commit on the current
    /// heads. The snapshot is the current projection; peers
    /// holding the ancestry verify it exactly, pruned/cloning
    /// peers adopt it (see [`DagEvent::Checkpoint`]).
    #[must_use]
    pub fn make_checkpoint(
        &self,
        author: String,
        device_id: String,
        wall_millis: u64,
        sign: &dyn Fn(&[u8]) -> HybridSignature,
    ) -> Commit {
        let snapshot = self.state();
        let parents = self.heads();
        Commit::sign_by(
            self.conversation_id.clone().unwrap_or_default(),
            parents.clone(),
            author,
            device_id,
            self.next_lamport(&parents),
            wall_millis,
            DagEvent::Checkpoint {
                state_hash: state_hash(&snapshot),
                covered_count: u64::try_from(self.commits.len()).unwrap_or(u64::MAX),
                snapshot: Box::new(snapshot),
            },
            sign,
        )
    }

    /// slice3: prune ancestry covered by the latest checkpoint:
    /// drop commits that are ancestors of the checkpoint's
    /// parents and are not needed as parents of kept commits.
    /// Returns the dropped commit ids (the caller deletes the
    /// persisted rows). Projection is unchanged: the checkpoint
    /// snapshot stands in for the pruned ancestry. No-op
    /// without a checkpoint.
    pub fn prune(&mut self) -> Vec<String> {
        let Some((checkpoint_id, parents)) = self
            .commits
            .iter()
            .filter(|(_, c)| matches!(c.event, DagEvent::Checkpoint { .. }))
            .max_by_key(|(_, c)| c.lamport)
            .map(|(id, c)| (id.clone(), c.parents.clone()))
        else {
            return Vec::new();
        };
        // Refuse to prune while a head is not a descendant of
        // the checkpoint: that concurrent branch is not covered
        // by the snapshot, and pruning shared ancestry would
        // orphan it / let the snapshot wipe it in projection.
        // The next merge commit makes every head a descendant.
        for head in self.heads() {
            if head != checkpoint_id
                && !self
                    .ancestors_of(std::slice::from_ref(&head))
                    .contains(&checkpoint_id)
            {
                return Vec::new();
            }
        }
        let mut dropped: BTreeSet<String> = self.ancestors_of(&parents);
        dropped.remove(&checkpoint_id);
        // Keep any dropped commit still named as a parent by a
        // kept commit (concurrent branch sharing ancestry),
        // transitively — pruning must never orphan a kept commit.
        loop {
            let mut needed: Vec<String> = Vec::new();
            for (id, commit) in &self.commits {
                if dropped.contains(id) {
                    continue;
                }
                for parent in &commit.parents {
                    // The checkpoint itself may lose its
                    // parents: that is the point of pruning.
                    if dropped.contains(parent) && parent != &checkpoint_id && id != &checkpoint_id
                    {
                        needed.push(parent.clone());
                    }
                }
            }
            if needed.is_empty() {
                break;
            }
            for id in needed {
                dropped.remove(&id);
            }
        }
        let dropped: Vec<String> = dropped.into_iter().collect();
        for id in &dropped {
            self.commits.remove(id);
        }
        self.heads_set.clear();
        self.ensure_heads();
        self.cached_state = None;
        self.cached_heads.clear();
        dropped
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
        self.merge_page_with_trust(page, resolve_key, &BTreeSet::new())
    }

    /// [`Self::merge_page`] with a checkpoint trust anchor
    /// (required for a page seeding an empty DAG from a
    /// checkpoint; see [`Self::insert_with_trust`]).
    pub fn merge_page_with_trust(
        &mut self,
        page: &[Commit],
        resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
        trusted_checkpoint_signers: &BTreeSet<String>,
    ) -> MergeReport {
        let mut report = MergeReport::default();
        for commit in page {
            let id = commit.id();
            match self.insert_with_trust(commit.clone(), resolve_key, trusted_checkpoint_signers) {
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
        // A snapshot-adopting checkpoint (its parents were pruned
        // away) stands in for all ancestry it dropped. Linearize
        // may place a concurrent branch commit before it (lower
        // lamport, no dependency); applying the snapshot at the
        // checkpoint's position would then wipe that branch from
        // the projection. Apply snapshot-adopting checkpoints
        // first instead: replaying the covered commits that are
        // still held on top of their own snapshot is a no-op
        // (event application is idempotent per commit id), and
        // every concurrent commit then lands after the snapshot.
        let linear = self.linearize(subset);
        let (adopting, rest): (Vec<String>, Vec<String>) = linear.into_iter().partition(|id| {
            self.commits.get(id).is_some_and(|commit| {
                matches!(commit.event, DagEvent::Checkpoint { .. })
                    && !commit.parents.iter().any(|parent| subset.contains(parent))
            })
        });
        let order: Vec<String> = adopting.into_iter().chain(rest).collect();
        let mut state = DagState::default();
        for id in &order {
            let Some(commit) = self.commits.get(id) else {
                continue;
            };
            // slice3: a checkpoint whose parents are in the
            // subset is a verified no-op; one whose ancestry
            // was pruned stands in for it via its snapshot.
            let ancestry_present = commit.parents.iter().any(|parent| subset.contains(parent));
            apply_event(&mut state, id, commit, ancestry_present);
        }
        // The latest checkpoint is the highest-lamport one held:
        // adopting checkpoints are applied before the replayed
        // covered prefix, so the last write here is not the
        // latest checkpoint by definition.
        if let Some((id, _)) = subset
            .iter()
            .filter_map(|id| {
                let commit = self.commits.get(id)?;
                matches!(commit.event, DagEvent::Checkpoint { .. }).then_some((id, commit.lamport))
            })
            .max_by_key(|(id, lamport)| (*lamport, (*id).clone()))
        {
            state.last_checkpoint = Some(id.clone());
        }
        state
    }
}

/// slice3: whether an event changes membership/roles (epoch
/// binding input).
fn is_membership_event(event: &DagEvent) -> bool {
    matches!(
        event,
        DagEvent::Genesis { .. }
            | DagEvent::Invite { .. }
            | DagEvent::Join
            | DagEvent::Leave
            | DagEvent::Promote { .. }
            | DagEvent::Demote { .. }
            | DagEvent::Ban { .. }
            | DagEvent::Unban { .. }
            | DagEvent::TransferOwnership { .. }
            | DagEvent::VoteBan { .. }
            | DagEvent::VoteUnban { .. }
            | DagEvent::RevokeDevice { .. }
    )
}

/// slice3: apply one commit to a projection. Shared by full
/// projection and the incremental insert cache, so both paths
/// produce identical state by construction.
#[expect(clippy::too_many_lines)]
fn apply_event(state: &mut DagState, id: &str, commit: &Commit, ancestry_present: bool) {
    match &commit.event {
        DagEvent::Genesis {
            title,
            mode,
            permissions,
        } => {
            state.title.clone_from(title);
            state.mode = *mode;
            state.permissions = *permissions;
            state.roles.insert(commit.author.clone(), DagRole::Owner);
        }
        DagEvent::Invite { peer } => {
            state.roles.insert(peer.clone(), DagRole::Invited);
        }
        DagEvent::Join => {
            state.roles.insert(commit.author.clone(), DagRole::Member);
            state.ban_votes.remove(&commit.author);
            state.unban_votes.remove(&commit.author);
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
            state.ban_votes.remove(peer);
            state.unban_votes.remove(peer);
        }
        DagEvent::Unban { peer } => {
            state.roles.insert(peer.clone(), DagRole::Left);
            state.ban_votes.remove(peer);
            state.unban_votes.remove(peer);
        }
        DagEvent::TransferOwnership { peer } => {
            state.roles.insert(commit.author.clone(), DagRole::Admin);
            state.roles.insert(peer.clone(), DagRole::Owner);
        }
        DagEvent::Message { body, reply_to } => {
            if state
                .messages
                .insert(
                    id.to_string(),
                    ProjectedMessage {
                        author: commit.author.clone(),
                        body: body.clone(),
                        body_ref: None,
                        edited: false,
                        deleted: false,
                        reactions: BTreeMap::new(),
                        reply_to: reply_to.clone(),
                        wall_millis: commit.wall_millis,
                    },
                )
                .is_none()
            {
                state.message_order.push(id.to_string());
            }
        }
        DagEvent::MessageRef { body_ref, reply_to } => {
            if state
                .messages
                .insert(
                    id.to_string(),
                    ProjectedMessage {
                        author: commit.author.clone(),
                        body: String::new(),
                        body_ref: Some(body_ref.clone()),
                        edited: false,
                        deleted: false,
                        reactions: BTreeMap::new(),
                        reply_to: reply_to.clone(),
                        wall_millis: commit.wall_millis,
                    },
                )
                .is_none()
            {
                state.message_order.push(id.to_string());
            }
        }
        DagEvent::Edit { target, body } => {
            if let Some(message) = state.messages.get_mut(target)
                && message.author == commit.author
                && !message.deleted
            {
                message.body.clone_from(body);
                message.body_ref = None;
                message.edited = true;
            }
        }
        DagEvent::Delete { target } => {
            if let Some(message) = state.messages.get_mut(target)
                && message.author == commit.author
            {
                message.body.clear();
                message.body_ref = None;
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
        // slice3 events below.
        DagEvent::File {
            name,
            mime,
            size_bytes,
            blake3_hex,
            reply_to,
        } => {
            if !state.files.iter().any(|file| file.commit_id == id) {
                state.files.push(ProjectedFile {
                    commit_id: id.to_string(),
                    author: commit.author.clone(),
                    name: name.clone(),
                    mime: mime.clone(),
                    size_bytes: *size_bytes,
                    blake3_hex: blake3_hex.clone(),
                    reply_to: reply_to.clone(),
                    wall_millis: commit.wall_millis,
                });
            }
        }
        DagEvent::CallHistory {
            call_kind,
            duration_secs,
            participants,
        } => {
            if !state.call_history.iter().any(|call| call.commit_id == id) {
                state.call_history.push(ProjectedCall {
                    commit_id: id.to_string(),
                    author: commit.author.clone(),
                    call_kind: call_kind.clone(),
                    duration_secs: *duration_secs,
                    participants: participants.clone(),
                    wall_millis: commit.wall_millis,
                });
            }
        }
        DagEvent::Profile { name } => {
            state.profiles.insert(commit.author.clone(), name.clone());
        }
        DagEvent::Rename { title } => {
            state.title.clone_from(title);
        }
        DagEvent::VoteBan { peer } => {
            // Only votes from peers admin-like at this point in
            // the linearization count; threshold is >50% of the
            // admin-like set at this same point. Deterministic
            // on every replica holding the same commits.
            if state
                .role(&commit.author)
                .is_some_and(DagRole::is_admin_like)
                && state.role(peer) != Some(DagRole::Owner)
            {
                let threshold = state.vote_threshold();
                let votes = state.ban_votes.entry(peer.clone()).or_default();
                votes.insert(commit.author.clone());
                if votes.len() >= threshold {
                    state.roles.insert(peer.clone(), DagRole::Banned);
                    state.ban_votes.remove(peer);
                    state.unban_votes.remove(peer);
                }
            }
        }
        DagEvent::VoteUnban { peer } => {
            if state
                .role(&commit.author)
                .is_some_and(DagRole::is_admin_like)
                && state.role(peer) == Some(DagRole::Banned)
            {
                let threshold = state.vote_threshold();
                let votes = state.unban_votes.entry(peer.clone()).or_default();
                votes.insert(commit.author.clone());
                if votes.len() >= threshold {
                    state.roles.insert(peer.clone(), DagRole::Left);
                    state.ban_votes.remove(peer);
                    state.unban_votes.remove(peer);
                }
            }
        }
        DagEvent::RevokeDevice { peer, device } => {
            state.revoked_devices.insert((peer.clone(), device.clone()));
        }
        DagEvent::Checkpoint { snapshot, .. } => {
            if ancestry_present {
                state.last_checkpoint = Some(id.to_string());
            } else {
                // Pruned/cloned root: adopt the snapshot, then
                // record this checkpoint as the latest.
                *state = (**snapshot).clone();
                state.last_checkpoint = Some(id.to_string());
            }
        }
    }
}

/// Shape checks that need no DAG state.
#[expect(clippy::too_many_lines)]
fn check_shape(commit: &Commit) -> Result<(), DagError> {
    if !valid_peer_id(&commit.author) {
        return Err(DagError::Malformed("bad author id"));
    }
    if !commit.device_id.is_empty() && !valid_peer_id(&commit.device_id) {
        return Err(DagError::Malformed("bad device id"));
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
        DagEvent::Genesis { title, .. } | DagEvent::Rename { title } => {
            if title.is_empty() || title.len() > MAX_TITLE_BYTES {
                return Err(DagError::Malformed("bad title"));
            }
        }
        DagEvent::Invite { peer }
        | DagEvent::Promote { peer }
        | DagEvent::Demote { peer }
        | DagEvent::Ban { peer }
        | DagEvent::Unban { peer }
        | DagEvent::VoteBan { peer }
        | DagEvent::VoteUnban { peer }
        | DagEvent::TransferOwnership { peer } => {
            if !valid_peer_id(peer) || *peer == commit.author {
                return Err(DagError::Malformed("bad subject peer"));
            }
        }
        DagEvent::Join | DagEvent::Leave | DagEvent::Delete { .. } => {}
        // slice3 shapes.
        DagEvent::File {
            name,
            mime,
            blake3_hex,
            ..
        } => {
            if name.is_empty()
                || name.len() > MAX_FILE_FIELD_BYTES
                || mime.is_empty()
                || mime.len() > MAX_FILE_FIELD_BYTES
                || !valid_id(blake3_hex)
            {
                return Err(DagError::Malformed("bad file event"));
            }
        }
        DagEvent::CallHistory {
            call_kind,
            participants,
            ..
        } => {
            if !matches!(call_kind.as_str(), "audio" | "video" | "group")
                || participants.is_empty()
                || participants.len() > MAX_CALL_PARTICIPANTS
                || participants.iter().any(|peer| !valid_peer_id(peer))
            {
                return Err(DagError::Malformed("bad call history event"));
            }
        }
        DagEvent::Profile { name } => {
            if name.is_empty() || name.len() > MAX_PROFILE_NAME_BYTES {
                return Err(DagError::Malformed("bad profile name"));
            }
        }
        DagEvent::RevokeDevice { peer, device } => {
            if !valid_peer_id(peer) || !valid_peer_id(device) {
                return Err(DagError::Malformed("bad revoke device event"));
            }
        }
        DagEvent::Checkpoint {
            snapshot,
            state_hash,
            ..
        } => {
            if !valid_id(state_hash)
                || !serde_json::to_vec(snapshot)
                    .is_ok_and(|json| json.len() <= MAX_CHECKPOINT_SNAPSHOT_BYTES)
            {
                return Err(DagError::Malformed("bad checkpoint event"));
            }
        }
        DagEvent::Message { body, .. } | DagEvent::Edit { body, .. } => {
            if body.is_empty() || body.len() > MAX_BODY_BYTES {
                return Err(DagError::Malformed("bad body"));
            }
        }
        DagEvent::MessageRef { body_ref, .. } => {
            // Inline-sized bodies must use Message (the body
            // itself belongs in history); absurd claims are
            // refused so a reference cannot promise a body no
            // live path could have carried.
            if !valid_id(&body_ref.blake3_hex)
                || body_ref.body_len <= MAX_BODY_BYTES as u64
                || body_ref.body_len > MAX_REFERENCED_BODY_BYTES
            {
                return Err(DagError::Malformed("bad body reference"));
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
    // slice3: reply anchors are commit ids.
    if let DagEvent::Message {
        reply_to: Some(target),
        ..
    }
    | DagEvent::MessageRef {
        reply_to: Some(target),
        ..
    }
    | DagEvent::File {
        reply_to: Some(target),
        ..
    } = &commit.event
        && !valid_id(target)
    {
        return Err(DagError::Malformed("bad reply anchor id"));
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
        | DagEvent::VoteBan { .. }
        | DagEvent::VoteUnban { .. }
        | DagEvent::RevokeDevice { .. }
        | DagEvent::TransferOwnership { .. } => check_membership_permission(commit, parent_state),
        DagEvent::Message { reply_to, .. }
        | DagEvent::MessageRef { reply_to, .. }
        | DagEvent::File { reply_to, .. } => {
            // slice3: post policy from the genesis table (feed
            // = admins only), reply anchor must be an ancestor
            // message the author had seen.
            let allowed = match parent_state.permissions.post {
                PostPolicy::Members => author_role.is_some_and(DagRole::can_post),
                PostPolicy::Admins => author_role.is_some_and(DagRole::is_admin_like),
            };
            if !allowed {
                return deny("posting not permitted for this role");
            }
            if let Some(target) = reply_to {
                ancestor_message(parent_state, target)?;
            }
            Ok(())
        }
        DagEvent::CallHistory { participants, .. } => {
            if !author_role.is_some_and(DagRole::can_post) {
                return deny("only members record call history");
            }
            if !participants.iter().any(|peer| peer == &commit.author) {
                return deny("call history author must be a participant");
            }
            Ok(())
        }
        DagEvent::Profile { .. } => {
            if author_role.is_some_and(DagRole::can_post) {
                Ok(())
            } else {
                deny("only members set a profile")
            }
        }
        DagEvent::Rename { .. } => {
            // Document mode lets members rename; elsewhere
            // admin-like only.
            let allowed = author_role.is_some_and(DagRole::is_admin_like)
                || (parent_state.mode == ConversationMode::Document
                    && author_role.is_some_and(DagRole::can_post));
            if allowed {
                Ok(())
            } else {
                deny("only admins rename")
            }
        }
        DagEvent::Checkpoint { .. } => {
            if author_role.is_some_and(DagRole::is_admin_like) {
                Ok(())
            } else {
                deny("only admins checkpoint")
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
#[expect(clippy::too_many_lines)]
fn check_membership_permission(commit: &Commit, parent_state: &DagState) -> Result<(), DagError> {
    let author_role = parent_state.role(&commit.author);
    let deny = |why: &'static str| Err(DagError::NotPermitted(why));
    match &commit.event {
        DagEvent::Invite { peer } => {
            // slice3: invite policy from genesis.
            let allowed = match parent_state.permissions.invite {
                InvitePolicy::Admins => author_role.is_some_and(DagRole::is_admin_like),
                InvitePolicy::Members | InvitePolicy::Anyone => {
                    author_role.is_some_and(DagRole::can_post)
                }
            };
            if !allowed {
                return deny("inviting not permitted for this role");
            }
            if parent_state.mode == ConversationMode::OneToOne
                && parent_state
                    .roles
                    .values()
                    .filter(|role| role.can_post() || **role == DagRole::Invited)
                    .count()
                    >= 2
            {
                return deny("one-to-one conversation is full");
            }
            match parent_state.role(peer) {
                None | Some(DagRole::Left) => Ok(()),
                Some(DagRole::Banned) => deny("banned peer must be unbanned first"),
                Some(_) => deny("peer already in conversation"),
            }
        }
        DagEvent::Join => {
            if author_role == Some(DagRole::Invited) {
                return Ok(());
            }
            // slice3: public/feed open join for unknown or
            // previously-left peers; banned peers never join.
            if parent_state.permissions.invite == InvitePolicy::Anyone
                && matches!(author_role, None | Some(DagRole::Left))
            {
                if parent_state.mode == ConversationMode::OneToOne {
                    return deny("one-to-one requires an invite");
                }
                return Ok(());
            }
            deny("only an invited peer can join")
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
            // slice3: ban policy from genesis.
            match parent_state.permissions.ban {
                BanPolicy::AdminDirect => {
                    if !author_role.is_some_and(DagRole::is_admin_like) {
                        return deny("only admins ban");
                    }
                }
                BanPolicy::AdminVote => {
                    return deny("bans require an admin vote in this conversation");
                }
                BanPolicy::OwnerOnly => {
                    if author_role != Some(DagRole::Owner) {
                        return deny("only the owner bans");
                    }
                }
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
            match parent_state.permissions.ban {
                BanPolicy::AdminDirect => {
                    if !author_role.is_some_and(DagRole::is_admin_like) {
                        return deny("only admins unban");
                    }
                }
                BanPolicy::AdminVote => {
                    return deny("unbans require an admin vote in this conversation");
                }
                BanPolicy::OwnerOnly => {
                    if author_role != Some(DagRole::Owner) {
                        return deny("only the owner unbans");
                    }
                }
            }
            if parent_state.role(peer) == Some(DagRole::Banned) {
                Ok(())
            } else {
                deny("peer is not banned")
            }
        }
        // slice3: vote-to-ban/unban. Voters are admin-like at
        // the parents; the projection applies the outcome once
        // >50% of admins have voted. Duplicate votes are
        // refused so history is not spammed.
        DagEvent::VoteBan { peer } => {
            if !author_role.is_some_and(DagRole::is_admin_like) {
                return deny("only admins vote to ban");
            }
            match parent_state.role(peer) {
                Some(DagRole::Member | DagRole::Invited | DagRole::Left) => {}
                Some(DagRole::Admin) if author_role == Some(DagRole::Owner) => {}
                Some(DagRole::Owner) => return deny("the owner cannot be banned"),
                Some(DagRole::Admin) => return deny("only the owner votes to ban an admin"),
                Some(DagRole::Banned) => return deny("already banned"),
                None => return deny("unknown peer"),
            }
            if parent_state
                .ban_votes
                .get(peer)
                .is_some_and(|votes| votes.contains(&commit.author))
            {
                return deny("already voted to ban this peer");
            }
            Ok(())
        }
        DagEvent::VoteUnban { peer } => {
            if !author_role.is_some_and(DagRole::is_admin_like) {
                return deny("only admins vote to unban");
            }
            if parent_state.role(peer) != Some(DagRole::Banned) {
                return deny("peer is not banned");
            }
            if parent_state
                .unban_votes
                .get(peer)
                .is_some_and(|votes| votes.contains(&commit.author))
            {
                return deny("already voted to unban this peer");
            }
            Ok(())
        }
        // slice3: device revocation — self-service for own
        // devices, admin-like for a member's device. The owner
        // device can only be revoked by the owner themself.
        DagEvent::RevokeDevice { peer, device } => {
            if parent_state.device_revoked(peer, device) {
                return deny("device already revoked");
            }
            if *peer == commit.author {
                if author_role.is_some_and(DagRole::can_post) {
                    Ok(())
                } else {
                    deny("only a member revokes own devices")
                }
            } else if author_role.is_some_and(DagRole::is_admin_like)
                && parent_state.role(peer).is_some_and(DagRole::can_post)
                && parent_state.role(peer) != Some(DagRole::Owner)
            {
                Ok(())
            } else {
                deny("only admins revoke a member device")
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

#[expect(clippy::too_many_lines)]
fn encode_event(event: &DagEvent, out: &mut Vec<u8>) {
    match event {
        DagEvent::Genesis {
            title,
            mode,
            permissions,
        } => {
            push_field(out, b"genesis");
            push_field(out, title.as_bytes());
            // slice3: mode + permission table are signed.
            push_field(out, mode.as_str().as_bytes());
            push_u64(out, permissions.invite.code());
            push_u64(out, permissions.post.code());
            push_u64(out, permissions.ban.code());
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
        DagEvent::Message { body, reply_to } => {
            push_field(out, b"message");
            push_field(out, body.as_bytes());
            push_field(out, reply_to.as_deref().unwrap_or_default().as_bytes());
        }
        DagEvent::MessageRef { body_ref, reply_to } => {
            push_field(out, b"message_ref");
            push_field(out, body_ref.blake3_hex.as_bytes());
            push_u64(out, body_ref.body_len);
            push_field(out, reply_to.as_deref().unwrap_or_default().as_bytes());
        }
        // slice3 event encodings.
        DagEvent::File {
            name,
            mime,
            size_bytes,
            blake3_hex,
            reply_to,
        } => {
            push_field(out, b"file");
            push_field(out, name.as_bytes());
            push_field(out, mime.as_bytes());
            push_u64(out, *size_bytes);
            push_field(out, blake3_hex.as_bytes());
            push_field(out, reply_to.as_deref().unwrap_or_default().as_bytes());
        }
        DagEvent::CallHistory {
            call_kind,
            duration_secs,
            participants,
        } => {
            push_field(out, b"call_history");
            push_field(out, call_kind.as_bytes());
            push_u64(out, *duration_secs);
            push_u64(out, participants.len() as u64);
            for peer in participants {
                push_field(out, peer.as_bytes());
            }
        }
        DagEvent::Profile { name } => {
            push_field(out, b"profile");
            push_field(out, name.as_bytes());
        }
        DagEvent::Rename { title } => {
            push_field(out, b"rename");
            push_field(out, title.as_bytes());
        }
        DagEvent::VoteBan { peer } => {
            push_field(out, b"vote_ban");
            push_field(out, peer.as_bytes());
        }
        DagEvent::VoteUnban { peer } => {
            push_field(out, b"vote_unban");
            push_field(out, peer.as_bytes());
        }
        DagEvent::RevokeDevice { peer, device } => {
            push_field(out, b"revoke_device");
            push_field(out, peer.as_bytes());
            push_field(out, device.as_bytes());
        }
        DagEvent::Checkpoint {
            snapshot,
            state_hash,
            covered_count,
        } => {
            push_field(out, b"checkpoint");
            push_field(out, state_hash.as_bytes());
            push_u64(out, *covered_count);
            // Snapshot bytes are signed via their hash plus the
            // canonical JSON length; the hash check at insert
            // binds the exact snapshot content.
            let json = serde_json::to_vec(snapshot).unwrap_or_default();
            push_field(out, &json);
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
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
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
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

// slice3: store persistence. The messaging layer owns the
// commit shape; the store holds opaque encrypted rows keyed by
// conversation/commit id plus per-group meta.

/// Outcome of loading a persisted DAG.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DagLoadReport {
    /// Commits accepted into the DAG.
    pub loaded: usize,
    /// Rows rejected (corrupt/forged/orphaned), by commit id.
    pub rejected: Vec<String>,
}

/// Persist commits of `dag` not in `already_persisted`,
/// updating the set. Returns rows written. Meta is written by
/// [`persist_dag_meta`] so callers control clone progress.
///
/// # Errors
///
/// Returns the store error if writing the commit rows fails.
pub fn persist_new_commits<S: std::hash::BuildHasher>(
    store: &aether_store::Store,
    dag: &ConversationDag,
    already_persisted: &mut std::collections::HashSet<String, S>,
) -> Result<usize, aether_store::StoreError> {
    let Some(conversation_id) = dag.conversation_id() else {
        return Ok(0);
    };
    let mut records = Vec::new();
    let mut pending_ids = Vec::new();
    for commit in dag.linearized() {
        let id = commit.id();
        if already_persisted.contains(&id) {
            continue;
        }
        records.push(aether_store::DagCommitRecord {
            conversation_id: conversation_id.to_string(),
            commit_id: id.clone(),
            lamport: commit.lamport,
            author: commit.author.clone(),
            payload_json: serde_json::to_string(commit).unwrap_or_default(),
        });
        pending_ids.push(id);
    }
    let written = records.len();
    // Mark persisted only after the write lands: marking
    // first made a failed write claim durability forever,
    // so those commits were never retried this process.
    store.put_dag_commits(&records)?;
    already_persisted.extend(pending_ids);
    Ok(written)
}

/// Write/update the per-group DAG meta row from live DAG state.
///
/// # Errors
///
/// Returns the store error if writing the meta row fails.
pub fn persist_dag_meta(
    store: &aether_store::Store,
    app_conversation_id: &str,
    dag: &ConversationDag,
    clone_total: u64,
    updated_millis: u64,
) -> Result<(), aether_store::StoreError> {
    let (_, binding) = dag.epoch_binding();
    store.put_dag_meta(&aether_store::DagMetaRecord {
        app_conversation_id: app_conversation_id.to_string(),
        dag_conversation_id: dag.conversation_id().unwrap_or_default().to_string(),
        heads: dag.heads(),
        commit_count: u64::try_from(dag.len()).unwrap_or(u64::MAX),
        checkpoint_id: dag.state().last_checkpoint,
        clone_total,
        updated_millis,
        epoch_binding_hex: to_hex(&binding),
    })
}

/// Load a persisted DAG conversation, re-validating every
/// commit (signature, ancestry, role-at-parents) on the way
/// in: stored rows are never trusted blindly. A checkpoint
/// root (pruned history) loads first; the rest follow in
/// lamport order, retrying orphans until no progress.
///
/// # Errors
///
/// Returns the store error if reading the commit rows fails.
pub fn load_dag(
    store: &aether_store::Store,
    dag_conversation_id: &str,
    resolve_key: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    trusted_checkpoint_signers: &BTreeSet<String>,
) -> Result<(ConversationDag, DagLoadReport), aether_store::StoreError> {
    let rows = store.list_dag_commits(dag_conversation_id)?;
    let mut commits: Vec<Commit> = Vec::with_capacity(rows.len());
    let mut report = DagLoadReport::default();
    for row in rows {
        match serde_json::from_str::<Commit>(&row.payload_json) {
            Ok(commit) if commit.id() == row.commit_id => commits.push(commit),
            _ => report.rejected.push(row.commit_id),
        }
    }
    // Checkpoint root first only when genesis is absent
    // (pruned history); with full ancestry present the
    // checkpoint loads in lamport order and is verified
    // against its parents like any other commit.
    let has_genesis = commits
        .iter()
        .any(|c| matches!(c.event, DagEvent::Genesis { .. }));
    commits.sort_by(|a, b| {
        let rank = |c: &Commit| match c.event {
            DagEvent::Checkpoint { .. } if !has_genesis => 0,
            DagEvent::Genesis { .. } => 1,
            _ => 2,
        };
        (rank(a), a.lamport, &a.author, a.id()).cmp(&(rank(b), b.lamport, &b.author, b.id()))
    });
    let mut dag = ConversationDag::new();
    let mut pending = commits;
    loop {
        let mut progress = false;
        let mut next = Vec::new();
        for commit in pending {
            let id = commit.id();
            match dag.insert_with_trust(commit.clone(), resolve_key, trusted_checkpoint_signers) {
                Ok(_) => {
                    report.loaded += 1;
                    progress = true;
                }
                Err(DagError::UnknownParent(_)) => next.push(commit),
                Err(_) => report.rejected.push(id),
            }
        }
        pending = next;
        if pending.is_empty() || !progress {
            break;
        }
    }
    for commit in pending {
        report.rejected.push(commit.id());
    }
    Ok((dag, report))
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
                mode: ConversationMode::AdminInvites,
                permissions: PermissionTable::default(),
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
            DagEvent::Message {
                body: "hi".into(),
                reply_to: None,
            },
        );
        let bob_msg = signed_on(
            &dag,
            &peers,
            "bob",
            &base,
            DagEvent::Message {
                body: "hello".into(),
                reply_to: None,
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
                reply_to: None,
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
            DagEvent::Genesis {
                title: "g".into(),
                mode: ConversationMode::AdminInvites,
                permissions: PermissionTable::default(),
            },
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
                reply_to: None,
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
            DagEvent::Message {
                body: "x".into(),
                reply_to: None,
            },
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
                reply_to: None,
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
                reply_to: None,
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
                reply_to: None,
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
                reply_to: None,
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
                reply_to: None,
            },
        );
        commit.event = DagEvent::Message {
            body: "tampered".into(),
            reply_to: None,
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
            DagEvent::Message {
                body: "x".into(),
                reply_to: None,
            },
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
            DagEvent::Message {
                body: "x".into(),
                reply_to: None,
            },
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
                    reply_to: None,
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
            DagEvent::Message {
                body: "new".into(),
                reply_to: None,
            },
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
    // slice3 tests below.

    fn genesis_mode(dag: &mut ConversationDag, peers: &[Peer], mode: ConversationMode) -> String {
        append(
            dag,
            peers,
            "owner",
            DagEvent::Genesis {
                title: "room".into(),
                mode,
                permissions: mode.default_permissions(),
            },
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn public_mode_open_join_and_vote_ban() {
        let peers = peers();
        let mut dag = ConversationDag::new();
        genesis_mode(&mut dag, &peers, ConversationMode::Public);
        // Alice joins uninvited (public), bob too.
        append(&mut dag, &peers, "alice", DagEvent::Join);
        append(&mut dag, &peers, "bob", DagEvent::Join);
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Message {
                body: "hi".into(),
                reply_to: None,
            },
        );
        // Direct ban refused in vote mode, even by owner.
        let direct = signed_on(
            &dag,
            &peers,
            "owner",
            &dag.heads(),
            DagEvent::Ban {
                peer: "alice".into(),
            },
        );
        assert!(matches!(
            dag.insert(direct, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        // Promote bob: admins = {owner, bob}, threshold 2.
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Promote { peer: "bob".into() },
        );
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::VoteBan {
                peer: "alice".into(),
            },
        );
        assert_eq!(
            dag.state().role("alice"),
            Some(DagRole::Member),
            "1/2 votes: not yet"
        );
        assert_eq!(dag.state().ban_votes["alice"].len(), 1);
        // Duplicate vote refused.
        let dup = signed_on(
            &dag,
            &peers,
            "owner",
            &dag.heads(),
            DagEvent::VoteBan {
                peer: "alice".into(),
            },
        );
        assert!(matches!(
            dag.insert(dup, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::VoteBan {
                peer: "alice".into(),
            },
        );
        assert_eq!(dag.state().role("alice"), Some(DagRole::Banned));
        assert!(dag.state().ban_votes.is_empty());
        // Banned cannot rejoin public room; vote-unban restores.
        let rejoin = signed_on(&dag, &peers, "alice", &dag.heads(), DagEvent::Join);
        assert!(matches!(
            dag.insert(rejoin, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::VoteUnban {
                peer: "alice".into(),
            },
        );
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::VoteUnban {
                peer: "alice".into(),
            },
        );
        assert_eq!(dag.state().role("alice"), Some(DagRole::Left));
        append(&mut dag, &peers, "alice", DagEvent::Join);
        assert_eq!(dag.state().role("alice"), Some(DagRole::Member));
    }

    #[test]
    fn feed_admins_post_and_member_invites_mode() {
        let peers = peers();
        let mut dag = ConversationDag::new();
        genesis_mode(&mut dag, &peers, ConversationMode::Feed);
        append(&mut dag, &peers, "alice", DagEvent::Join);
        let post = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Message {
                body: "spam".into(),
                reply_to: None,
            },
        );
        assert!(matches!(
            dag.insert(post, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Message {
                body: "news".into(),
                reply_to: None,
            },
        );
        // Member-invites: plain member invites.
        let mut dag2 = ConversationDag::new();
        genesis_mode(&mut dag2, &peers, ConversationMode::MemberInvites);
        append(
            &mut dag2,
            &peers,
            "owner",
            DagEvent::Invite {
                peer: "alice".into(),
            },
        );
        append(&mut dag2, &peers, "alice", DagEvent::Join);
        append(
            &mut dag2,
            &peers,
            "alice",
            DagEvent::Invite { peer: "bob".into() },
        );
        append(&mut dag2, &peers, "bob", DagEvent::Join);
        assert_eq!(dag2.state().role("bob"), Some(DagRole::Member));
        assert_eq!(dag2.state().mode, ConversationMode::MemberInvites);
        // One-to-one cap.
        let mut dag3 = ConversationDag::new();
        genesis_mode(&mut dag3, &peers, ConversationMode::OneToOne);
        append(
            &mut dag3,
            &peers,
            "owner",
            DagEvent::Invite {
                peer: "alice".into(),
            },
        );
        let third = signed_on(
            &dag3,
            &peers,
            "owner",
            &dag3.heads(),
            DagEvent::Invite { peer: "bob".into() },
        );
        assert!(matches!(
            dag3.insert(third, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
    }

    #[test]
    fn reply_file_call_profile_rename_events() {
        let (peers, mut dag) = group();
        let root = append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Message {
                body: "root".into(),
                reply_to: None,
            },
        );
        let reply = append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Message {
                body: "re".into(),
                reply_to: Some(root.clone()),
            },
        );
        // Reply to a non-ancestor / unknown anchor rejected.
        let bad = signed_on(
            &dag,
            &peers,
            "bob",
            &dag.heads(),
            DagEvent::Message {
                body: "orphan".into(),
                reply_to: Some("a".repeat(ID_HEX_LEN)),
            },
        );
        assert_eq!(dag.insert(bad, &resolver(&peers)), Err(DagError::BadTarget));
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::File {
                name: "photo.jpg".into(),
                mime: "image/jpeg".into(),
                size_bytes: 1234,
                blake3_hex: "b".repeat(ID_HEX_LEN),
                reply_to: Some(root.clone()),
            },
        );
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::CallHistory {
                call_kind: "video".into(),
                duration_secs: 95,
                participants: vec!["alice".into(), "bob".into()],
            },
        );
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Profile {
                name: "Alice A".into(),
            },
        );
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Rename {
                title: "renamed".into(),
            },
        );
        let state = dag.state();
        assert_eq!(
            state.messages[&reply].reply_to.as_deref(),
            Some(root.as_str())
        );
        assert_eq!(state.files.len(), 1);
        assert_eq!(state.files[0].name, "photo.jpg");
        assert_eq!(state.call_history[0].duration_secs, 95);
        assert_eq!(state.profiles["alice"], "Alice A");
        assert_eq!(state.title, "renamed");
        // Member rename refused outside document mode.
        let rename = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Rename {
                title: "hijack".into(),
            },
        );
        assert!(matches!(
            dag.insert(rename, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
    }

    #[test]
    fn revoked_device_cannot_author_at_parents() {
        let (peers, mut dag) = group();
        let parents = dag.heads();
        let from_phone = Commit::sign_with_device(
            dag.conversation_id().unwrap().to_string(),
            parents.clone(),
            "alice".into(),
            "alice-phone".into(),
            dag.next_lamport(&parents),
            3_000,
            DagEvent::Message {
                body: "from phone".into(),
                reply_to: None,
            },
            keypair(&peers, "alice"),
        );
        assert!(dag.insert(from_phone, &resolver(&peers)).is_ok());
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::RevokeDevice {
                peer: "alice".into(),
                device: "alice-phone".into(),
            },
        );
        // New commit from revoked device (parents include the
        // revocation) is rejected; another device still works.
        let heads = dag.heads();
        let after = Commit::sign_with_device(
            dag.conversation_id().unwrap().to_string(),
            heads.clone(),
            "alice".into(),
            "alice-phone".into(),
            dag.next_lamport(&heads),
            3_100,
            DagEvent::Message {
                body: "stolen".into(),
                reply_to: None,
            },
            keypair(&peers, "alice"),
        );
        assert!(matches!(
            dag.insert(after, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        let tablet = Commit::sign_with_device(
            dag.conversation_id().unwrap().to_string(),
            heads.clone(),
            "alice".into(),
            "alice-tablet".into(),
            dag.next_lamport(&heads),
            3_200,
            DagEvent::Message {
                body: "from tablet".into(),
                reply_to: None,
            },
            keypair(&peers, "alice"),
        );
        assert!(dag.insert(tablet, &resolver(&peers)).is_ok());
        assert!(dag.state().device_revoked("alice", "alice-phone"));
    }

    #[test]
    fn checkpoint_prune_and_clone_from_checkpoint() {
        let (peers, mut dag) = group();
        for i in 0..6 {
            append(
                &mut dag,
                &peers,
                "alice",
                DagEvent::Message {
                    body: format!("m{i}"),
                    reply_to: None,
                },
            );
        }
        let checkpoint =
            dag.make_checkpoint("owner".into(), "owner-phone".into(), 4_000, &|bytes| {
                keypair(&peers, "owner").sign(bytes)
            });
        let checkpoint_id = checkpoint.id();
        assert!(dag.insert(checkpoint, &resolver(&peers)).is_ok());
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Message {
                body: "after".into(),
                reply_to: None,
            },
        );
        let full_state = dag.state();
        // Clone from pruned replica: checkpoint + suffix only.
        let mut pruned = dag.clone();
        let dropped = pruned.prune();
        assert_ne!(dropped, [] as [String; 0]);
        assert!(pruned.len() < dag.len());
        assert_eq!(pruned.state().messages.len(), full_state.messages.len());
        assert_eq!(pruned.state().roles, full_state.roles);
        assert_eq!(
            pruned.state().last_checkpoint.as_deref(),
            Some(checkpoint_id.as_str())
        );
        // Empty replica clones from the pruned page.
        let page = pruned.missing_for(&[], 100);
        let mut clone = ConversationDag::new();
        // Without a trust anchor the checkpoint root is refused.
        let untrusted = clone.merge_page(&page.commits, &resolver(&peers));
        assert_ne!(
            untrusted.rejected,
            [] as [(String, crate::conversation_dag::DagError); 0]
        );
        assert!(clone.is_empty());
        let trusted: BTreeSet<String> = std::iter::once("owner".to_string()).collect();
        let report = clone.merge_page_with_trust(&page.commits, &resolver(&peers), &trusted);
        assert!(report.rejected.is_empty(), "{:?}", report.rejected);
        assert_eq!(clone.state().messages.len(), full_state.messages.len());
        assert_eq!(clone.conversation_id(), dag.conversation_id());
        // Forged checkpoint snapshot (hash mismatch) rejected.
        let mut forged = dag.make_checkpoint("owner".into(), String::new(), 4_100, &|bytes| {
            keypair(&peers, "owner").sign(bytes)
        });
        if let DagEvent::Checkpoint { snapshot, .. } = &mut forged.event {
            snapshot.title = "forged".into();
        }
        // Re-sign so only the hash binding can catch it.
        let forged = Commit::sign(
            forged.conversation_id.clone(),
            forged.parents.clone(),
            forged.author.clone(),
            forged.lamport,
            forged.wall_millis,
            forged.event.clone(),
            keypair(&peers, "owner"),
        );
        assert!(dag.insert(forged, &resolver(&peers)).is_err());
    }

    #[test]
    fn epoch_binding_tracks_membership_not_messages() {
        let (peers, mut dag) = group();
        let (count0, binding0) = dag.epoch_binding();
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Message {
                body: "hi".into(),
                reply_to: None,
            },
        );
        let (count1, binding1) = dag.epoch_binding();
        assert_eq!(
            (count0, binding0),
            (count1, binding1),
            "messages do not rekey"
        );
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Ban { peer: "bob".into() },
        );
        let (count2, binding2) = dag.epoch_binding();
        assert_eq!(count2, count1 + 1);
        assert_ne!(binding2, binding1);
        // Deterministic across replicas + epoch key derivation.
        let secret = [9u8; 32];
        let conv = dag.conversation_id().unwrap();
        assert_eq!(
            derive_epoch_key(&secret, conv, &binding2),
            derive_epoch_key(&secret, conv, &binding2)
        );
        assert_ne!(
            derive_epoch_key(&secret, conv, &binding2),
            derive_epoch_key(&secret, conv, &binding1)
        );
        // Replica with same commits derives the same binding.
        let page = dag.missing_for(&[], 100);
        let mut replica = ConversationDag::new();
        replica.merge_page(&page.commits, &resolver(&peers));
        assert_eq!(replica.epoch_binding(), dag.epoch_binding());
        assert_eq!(
            replica.state(),
            dag.state(),
            "incremental == full projection"
        );
    }

    #[test]
    fn forged_checkpoint_root_cannot_self_certify_owner() {
        // P0-4 regression: mallory fabricates a snapshot naming
        // herself owner and signs a checkpoint over it. An empty
        // DAG must refuse it with no trust anchor, and also with
        // an anchor naming the real owner (not mallory).
        let peers = peers();
        let mut snapshot = DagState {
            title: "forged".into(),
            ..Default::default()
        };
        snapshot.roles.insert("mallory".into(), DagRole::Owner);
        snapshot.roles.insert("alice".into(), DagRole::Member);
        let forged = Commit::sign(
            "c".repeat(ID_HEX_LEN),
            vec!["d".repeat(ID_HEX_LEN)],
            "mallory".into(),
            10,
            5_000,
            DagEvent::Checkpoint {
                state_hash: state_hash(&snapshot),
                covered_count: 10,
                snapshot: Box::new(snapshot),
            },
            keypair(&peers, "mallory"),
        );
        let mut dag = ConversationDag::new();
        assert!(matches!(
            dag.insert(forged.clone(), &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        let trusted: BTreeSet<String> = std::iter::once("owner".to_string()).collect();
        assert!(matches!(
            dag.insert_with_trust(forged, &resolver(&peers), &trusted),
            Err(DagError::NotPermitted(_))
        ));
        assert!(dag.is_empty());
    }

    #[test]
    fn prune_refused_with_concurrent_non_descendant_head() {
        // P1-1: checkpoint on one fork, concurrent head on the
        // other — prune must refuse until a merge commit lands.
        let (peers, mut dag) = group();
        let base = dag.heads();
        let alice_msg = signed_on(
            &dag,
            &peers,
            "alice",
            &base,
            DagEvent::Message {
                body: "a".into(),
                reply_to: None,
            },
        );
        let bob_msg = signed_on(
            &dag,
            &peers,
            "bob",
            &base,
            DagEvent::Message {
                body: "b".into(),
                reply_to: None,
            },
        );
        assert!(dag.insert(alice_msg, &resolver(&peers)).is_ok());
        // Checkpoint covers alice fork only (heads = alice_msg).
        let checkpoint = dag.make_checkpoint("owner".into(), String::new(), 6_000, &|bytes| {
            keypair(&peers, "owner").sign(bytes)
        });
        assert!(dag.insert(checkpoint, &resolver(&peers)).is_ok());
        // Concurrent bob head arrives: not a checkpoint descendant.
        assert!(dag.insert(bob_msg, &resolver(&peers)).is_ok());
        assert_eq!(dag.heads().len(), 2);
        let before = dag.len();
        assert!(dag.prune().is_empty(), "prune refused with concurrent head");
        assert_eq!(dag.len(), before);
        // Merge commit makes the single head a descendant; the
        // state still contains both fork messages.
        append(
            &mut dag,
            &peers,
            "owner",
            DagEvent::Message {
                body: "merge".into(),
                reply_to: None,
            },
        );
        assert_eq!(dag.state().messages.len(), 3);
        assert_ne!(dag.prune(), [] as [String; 0]);
        assert_eq!(
            dag.state().messages.len(),
            3,
            "snapshot + suffix projection intact"
        );
    }

    #[test]
    fn empty_device_id_rejected_after_revocation() {
        // P1-6: after alice-phone is revoked, alice commits with
        // no device id are refused; named other devices pass.
        let (peers, mut dag) = group();
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::RevokeDevice {
                peer: "alice".into(),
                device: "alice-phone".into(),
            },
        );
        let anonymous = signed_on(
            &dag,
            &peers,
            "alice",
            &dag.heads(),
            DagEvent::Message {
                body: "anon".into(),
                reply_to: None,
            },
        );
        assert!(matches!(
            dag.insert(anonymous, &resolver(&peers)),
            Err(DagError::NotPermitted(_))
        ));
        // Bob (no revoked devices) may still omit device id.
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Message {
                body: "bob ok".into(),
                reply_to: None,
            },
        );
    }

    #[test]
    fn large_body_hash_reference_commit_projects_and_verifies() {
        // slice3 completion: bodies over MAX_BODY_BYTES commit
        // by hash reference instead of being skipped; the body
        // itself travels the live path and is verified against
        // the signed reference.
        let (peers, mut dag) = group();
        let body = "x".repeat(MAX_BODY_BYTES + 1);
        let reference = body_ref_for(&body);
        assert_eq!(reference.body_len, body.len() as u64);
        assert!(verify_body_ref(&body, &reference));
        assert!(!verify_body_ref("tampered", &reference));
        let id = append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::MessageRef {
                body_ref: reference.clone(),
                reply_to: None,
            },
        );
        let projected = &dag.state().messages[&id];
        assert_eq!(projected.body, "");
        assert_eq!(projected.body_ref.as_ref(), Some(&reference));
        assert_eq!(dag.state().message_order, vec![id.clone()]);
        // A reference claiming an inline-sized body is
        // malformed (inline bodies must use Message), as is a
        // bad hash or an absurd length.
        for bad in [
            BodyRef {
                blake3_hex: reference.blake3_hex.clone(),
                body_len: MAX_BODY_BYTES as u64,
            },
            BodyRef {
                blake3_hex: "zz".repeat(32),
                body_len: MAX_BODY_BYTES as u64 + 1,
            },
            BodyRef {
                blake3_hex: reference.blake3_hex.clone(),
                body_len: MAX_REFERENCED_BODY_BYTES + 1,
            },
        ] {
            let commit = signed_on(
                &dag,
                &peers,
                "alice",
                &dag.heads(),
                DagEvent::MessageRef {
                    body_ref: bad,
                    reply_to: None,
                },
            );
            assert!(matches!(
                dag.insert(commit, &resolver(&peers)),
                Err(DagError::Malformed(_))
            ));
        }
        // Edit replaces the reference with inline text; delete
        // clears both.
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Edit {
                target: id.clone(),
                body: "short now".into(),
            },
        );
        let projected = &dag.state().messages[&id];
        assert_eq!(projected.body, "short now");
        assert_eq!(projected.body_ref, None);
        append(
            &mut dag,
            &peers,
            "alice",
            DagEvent::Delete { target: id.clone() },
        );
        let projected = &dag.state().messages[&id];
        assert!(projected.deleted);
        assert_eq!(projected.body_ref, None);
    }

    #[test]
    fn history_count_survives_checkpoint_prune() {
        // slice3 completion: the UI history count must not
        // shrink when covered ancestry is pruned locally.
        let (peers, mut dag) = group();
        for i in 0..4 {
            append(
                &mut dag,
                &peers,
                "alice",
                DagEvent::Message {
                    body: format!("m{i}"),
                    reply_to: None,
                },
            );
        }
        let checkpoint =
            dag.make_checkpoint("owner".into(), "owner-phone".into(), 4_000, &|bytes| {
                keypair(&peers, "owner").sign(bytes)
            });
        assert!(dag.insert(checkpoint, &resolver(&peers)).is_ok());
        append(
            &mut dag,
            &peers,
            "bob",
            DagEvent::Message {
                body: "after".into(),
                reply_to: None,
            },
        );
        let total = dag.len();
        assert_eq!(dag.history_count(), total);
        let mut pruned = dag.clone();
        assert_ne!(pruned.prune(), [] as [String; 0]);
        assert!(pruned.len() < total);
        assert_eq!(pruned.history_count(), total);
    }
}
