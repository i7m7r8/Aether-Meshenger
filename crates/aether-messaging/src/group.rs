//! Group sessions: one shared group key, fanned out per member.
//!
//! A group has a single symmetric group key shared by all members
//! (there are no per-sender sender keys). Messages are
//! AEAD-encrypted under that key, and the inner plaintext
//! carries the sender's hybrid (Ed25519 + ML-DSA-65)
//! authorship signature over [`group_message_signing_bytes`]:
//! the shared key proves membership, the signature proves
//! *which* member wrote it, post-quantum. Membership changes
//! rotate the key (forward secrecy for removed members: the old key
//! cannot decrypt messages sent after the rotation), and the new key
//! is distributed to each remaining member encrypted under that
//! member's 1:1 Double Ratchet.
//!
//! DAG epoch-key binding (live path): when the app supplies
//! the conversation DAG's membership-ancestry binding at
//! creation/rotation time, the distributed random secret is
//! *not* the usable key — the usable key is
//! `conversation_dag::derive_epoch_key(secret, dag_id,
//! binding)`, pinned for that epoch (later DAG sync never
//! re-derives mid-epoch, so replicas at different sync
//! points still share the epoch key; the next rotation
//! picks up the then-current binding). Distribution is
//! mixed-version honest: a recipient advertising the
//! `dag_epoch_key` capability receives
//! `magic || secret || binding || dag_id` inside the same
//! ratchet payload and derives the usable key itself; a
//! legacy/unknown recipient receives the usable key raw in
//! the original 32-byte payload, so old builds keep reading
//! and posting in the same group at the same epoch — they
//! hold the usable key, never the secret. With no DAG
//! binding available (genesis not cloned yet) the epoch
//! stays legacy raw-key, exactly as before.
//!
//! # Larger groups: what is (and is not) supported
//!
//! There is no server fan-out — ever. Every group message and every
//! key rotation is sent once per member over that member's 1:1 P2P
//! session, so group work is linear in the member count and a
//! membership change rekeys the whole group. That bounds the
//! practical size:
//!
//! * There is no fixed member limit (Jami-style). Key
//!   distribution to 200 members was measured in the test suite
//!   (`two_hundred_member_group_key_distribution`) and completes
//!   well inside a 30-second budget on this machine; larger
//!   groups simply take proportionally longer and use more
//!   bandwidth — capacity adapts to members' devices and
//!   networks, nobody is turned away by an artificial cap.
//! * Thousands of members (Telegram-scale) will be slow: a single
//!   membership change rotates the key and redistributes it to
//!   everyone, and every message is fanned out member by member.
//!   That is a deliberate consequence of being truly serverless,
//!   not a bug to work around with a relay.
//! * [`GroupSession::distribute_key_in_batches`] chunks the
//!   fan-out into [`KEY_DISTRIBUTION_BATCH_SIZE`]-member batches
//!   and reports one result per batch, so a large member add does
//!   not block on the slowest member and a failed batch can be
//!   retried on its own (via the app's best-effort distributor /
//!   the `PendingGroupDeliveryRecord` retry queue) instead of
//!   aborting the whole distribution.
//! * [`member_page`], [`member_page_count`] and
//!   [`page_of_member`] page the member list so the UI can render
//!   a large group without holding the whole list in one view.

use aether_crypto::{
    aead::{decrypt, encrypt},
    ratchet::{Ratchet, RatchetMessage},
};
use rand::{TryRng, rngs::SysRng};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{MessagingError, Result, now_millis};

/// Domain tag for the hybrid authorship signature inside
/// a sealed group message (see
/// [`group_message_signing_bytes`]).
const GROUP_MESSAGE_SIGNATURE_DOMAIN: &[u8] = b"aether group message authorship v1";
/// Domain tag for the v2 authorship signature, which also
/// binds the channel-comment target (see
/// [`group_message_signing_bytes_v2`]).
const GROUP_MESSAGE_SIGNATURE_DOMAIN_V2: &[u8] = b"aether group message authorship v2";

/// Canonical bytes the sender hybrid-signs (Ed25519 +
/// ML-DSA-65, `aether-crypto` identity scheme) inside a
/// sealed group message: domain, group id, key epoch,
/// sender id, message id, send time and text, every field
/// length-prefixed so no field split can alias another.
///
/// Why: the shared group key authenticates *membership*,
/// and the transport endpoint id authenticates the sender
/// only classically (Ed25519) — a quantum-capable member
/// holding the group key could derive another member's
/// endpoint secret from its public id, dial as them, and
/// post as them. The hybrid signature binds authorship to
/// the sender's post-quantum identity instead. It rides
/// inside the group-key AEAD (a text message can carry
/// the 3373-byte signature; a media packet cannot, which
/// is why group-call authorship differs), and older
/// receivers ignore the extra inner field. Receivers
/// require it exactly when the sender is known to sign
/// (advertised capability + known signing key), so an
/// unsigned forgery claiming a signing member is refused
/// while a genuinely older member still posts.
#[must_use]
pub fn group_message_signing_bytes(
    group_id: Uuid,
    epoch: u32,
    sender_id: &str,
    message_id: Uuid,
    sent_millis: u64,
    text: &str,
) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::new();
    field(&mut out, GROUP_MESSAGE_SIGNATURE_DOMAIN);
    field(&mut out, group_id.as_bytes());
    field(&mut out, &epoch.to_be_bytes());
    field(&mut out, sender_id.as_bytes());
    field(&mut out, message_id.as_bytes());
    field(&mut out, &sent_millis.to_be_bytes());
    field(&mut out, text.as_bytes());
    out
}

/// V2 canonical authorship bytes: everything
/// [`group_message_signing_bytes`] binds, plus `comment_on`
/// (the channel post a subscriber comment replies to, `None`
/// for an ordinary post/group message). Senders sign v2
/// exactly when `comment_on` is present and v1 otherwise, so
/// older receivers keep verifying ordinary posts; a comment
/// flipped onto an admin post (or stripped off a comment)
/// fails verification instead of changing classification.
#[must_use]
#[allow(clippy::too_many_arguments)] // mirrors the v1 field list plus the comment target
pub fn group_message_signing_bytes_v2(
    group_id: Uuid,
    epoch: u32,
    sender_id: &str,
    message_id: Uuid,
    sent_millis: u64,
    text: &str,
    comment_on: Option<Uuid>,
) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::new();
    field(&mut out, GROUP_MESSAGE_SIGNATURE_DOMAIN_V2);
    field(&mut out, group_id.as_bytes());
    field(&mut out, &epoch.to_be_bytes());
    field(&mut out, sender_id.as_bytes());
    field(&mut out, message_id.as_bytes());
    field(&mut out, &sent_millis.to_be_bytes());
    field(&mut out, text.as_bytes());
    match comment_on {
        Some(post_id) => {
            out.push(1);
            field(&mut out, post_id.as_bytes());
        }
        None => out.push(0),
    }
    out
}

/// How many members one key-distribution batch covers. A batch is
/// one unit of work for the caller: encrypt the group key for each
/// member in the batch, send those messages, then move on. Ten
/// keeps a single batch fast while still making progress on a
/// 200-member group in twenty batches.
pub const KEY_DISTRIBUTION_BATCH_SIZE: usize = 10;

/// Default member-list page size for the UI: one screen of members
/// at a time.
pub const MEMBER_PAGE_SIZE: usize = 50;

/// Groups and channels have no fixed member limit
/// (Jami-style): fan-out cost grows linearly with members and
/// adapts to devices/networks instead of rejecting people.
/// Kept as a call-site hook so the app has one place to surface
/// a size warning if it ever wants one; it never rejects.
///
/// # Errors
///
/// Never errors today.
pub fn validate_member_count(_count: usize) -> Result<()> {
    Ok(())
}

/// One page of a member list: `members[start..end]` for
/// `page` (0-based) of `page_size`, or an empty slice when the page
/// is past the end. `page_size == 0` returns an empty slice.
#[must_use]
pub fn member_page(members: &[String], page: usize, page_size: usize) -> &[String] {
    if page_size == 0 {
        return &[];
    }
    let Some(start) = page.checked_mul(page_size) else {
        return &[];
    };
    if start >= members.len() {
        return &[];
    }
    let end = start.saturating_add(page_size).min(members.len());
    &members[start..end]
}

/// How many pages of `page_size` a list of `total` members needs.
/// `page_size == 0` reports 0 pages.
#[must_use]
pub fn member_page_count(total: usize, page_size: usize) -> usize {
    if page_size == 0 {
        return 0;
    }
    total.div_ceil(page_size)
}

/// Which 0-based page of `page_size` `peer` sits on, or `None`
/// when the peer is not a member. `page_size == 0` reports `None`.
#[must_use]
pub fn page_of_member(members: &[String], peer: &str, page_size: usize) -> Option<usize> {
    if page_size == 0 {
        return None;
    }
    members
        .iter()
        .position(|member| member == peer)
        .map(|index| index / page_size)
}

/// Magic prefix of a DAG-bound epoch-key distribution
/// payload: `magic || secret(32) || binding(32) ||
/// dag_conversation_id(64 hex)`, ratchet-encrypted like the
/// legacy bare 32-byte key. Length + magic make the forms
/// unambiguous; an older build refuses the longer payload
/// on its exact-32 length check rather than installing a
/// wrong key, which is why senders gate this form on the
/// recipient's advertised `dag_epoch_key` capability.
const EPOCH_KEY_PAYLOAD_MAGIC: &[u8; 5] = b"AEDK1";
/// Exact length of a DAG-bound distribution payload.
const EPOCH_KEY_PAYLOAD_LEN: usize = 5 + 32 + 32 + 64;

/// The DAG membership-ancestry binding one epoch key was
/// derived under (see module docs). The binding hash is
/// not secret — it chains membership commit ids — but it
/// only ever travels inside the ratchet-encrypted key
/// payload, never in a plaintext frame field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochKeyBinding {
    /// DAG conversation id (genesis commit id, 64 hex).
    pub dag_conversation_id: String,
    /// Membership-ancestry binding hash at rotation time.
    pub binding: [u8; 32],
}

impl EpochKeyBinding {
    /// Validated binding, or `None` for a malformed DAG id
    /// (not 64 lowercase hex) or an all-zero binding hash
    /// (never a real `epoch_binding` output).
    #[must_use]
    pub fn new(dag_conversation_id: String, binding: [u8; 32]) -> Option<Self> {
        let valid_id = dag_conversation_id.len() == 64
            && dag_conversation_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid_id || binding == [0u8; 32] {
            return None;
        }
        Some(Self {
            dag_conversation_id,
            binding,
        })
    }
}

/// A distributed epoch key as received: the usable key
/// every build encrypts under, plus — for the DAG-bound
/// form — the secret and binding it was derived from, so
/// this device can redistribute the bound form onward.
/// Legacy form: `epoch_secret`/`binding` are `None` and
/// the usable key is the distributed key itself.
#[derive(Clone)]
pub struct ReceivedEpochKey {
    /// Usable group key for this epoch.
    pub usable_key: Zeroizing<[u8; 32]>,
    /// Distributed secret the usable key was derived from.
    pub epoch_secret: Option<Zeroizing<[u8; 32]>>,
    /// Binding the usable key was derived under.
    pub binding: Option<EpochKeyBinding>,
}

impl ReceivedEpochKey {
    /// Legacy raw-key form.
    #[must_use]
    pub fn legacy(usable_key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            usable_key,
            epoch_secret: None,
            binding: None,
        }
    }
}

impl std::fmt::Debug for ReceivedEpochKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivedEpochKey")
            .field("usable_key", &"[redacted]")
            .field(
                "epoch_secret",
                &self.epoch_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("binding", &self.binding.is_some())
            .finish()
    }
}

/// A group session: shared key + membership + epoch.
///
/// `epoch` increments on every key rotation, so receivers can tell
/// which key a message needs.
/// `Debug` is redacted (the group key never prints) and the key
/// is zeroized on drop and on rotation.
#[derive(Clone)]
pub struct GroupSession {
    /// Group id.
    pub group_id: Uuid,
    /// Key epoch; increments on every rotation.
    pub epoch: u32,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Current usable shared group key: the distributed
    /// secret itself in legacy epochs, or
    /// `derive_epoch_key(secret, dag_id, binding)` in
    /// DAG-bound epochs. Every encrypt/decrypt/media path
    /// uses this key unchanged either way.
    pub group_key: Zeroizing<[u8; 32]>,
    /// Distributed secret of a DAG-bound epoch (`None` in
    /// legacy epochs, where `group_key` is the secret).
    /// Retained only so bound redistribution can hand the
    /// secret + binding to capable members; legacy members
    /// are handed `group_key` raw instead.
    pub epoch_secret: Option<Zeroizing<[u8; 32]>>,
    /// Binding this epoch's usable key was derived under,
    /// pinned at creation/rotation/install time.
    pub epoch_binding: Option<EpochKeyBinding>,
}

impl std::fmt::Debug for GroupSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSession")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("members", &self.members.len())
            .field("group_key", &"[redacted]")
            .field(
                "epoch_secret",
                &self.epoch_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("epoch_binding", &self.epoch_binding.is_some())
            .finish()
    }
}

impl Drop for GroupSession {
    fn drop(&mut self) {
        self.group_key.zeroize();
        if let Some(secret) = &mut self.epoch_secret {
            secret.zeroize();
        }
    }
}

impl GroupSession {
    /// Create a group session with a fresh random key, epoch 0.
    ///
    /// # Panics
    /// Panics if the OS random source is unavailable.
    #[must_use]
    pub fn new(group_id: Uuid, members: Vec<String>) -> Self {
        // Dedupe (order-preserving) and drop empty ids: a
        // duplicated roster entry would fan every message/key
        // out twice and inflate the member count, and an empty
        // id is never a reachable peer.
        let mut seen = std::collections::HashSet::new();
        let members: Vec<String> = members
            .into_iter()
            .filter(|member| crate::roles::valid_peer_id(member) && seen.insert(member.clone()))
            .collect();
        let mut group_key = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(&mut *group_key)
            .expect("OS random source unavailable");
        Self {
            group_id,
            epoch: 0,
            members,
            group_key,
            epoch_secret: None,
            epoch_binding: None,
        }
    }

    /// Bind the current (epoch-0, not yet distributed)
    /// secret to a DAG membership ancestry: the usable key
    /// becomes `derive_epoch_key(secret, dag_id, binding)`
    /// and the secret is retained for bound distribution.
    /// Returns `false` without changing anything when this
    /// epoch is already bound differently — re-binding
    /// mid-epoch would fork the usable key away from
    /// members who already received it; a rotation is the
    /// way to a new binding. Re-binding identically is a
    /// no-op success.
    pub fn bind_epoch_key(&mut self, binding: EpochKeyBinding) -> bool {
        match &self.epoch_binding {
            Some(existing) => *existing == binding,
            None => {
                let secret = self.group_key.clone();
                self.group_key = Zeroizing::new(crate::conversation_dag::derive_epoch_key(
                    &secret,
                    &binding.dag_conversation_id,
                    &binding.binding,
                ));
                self.epoch_secret = Some(secret);
                self.epoch_binding = Some(binding);
                true
            }
        }
    }

    /// Rotate to a fresh random group key and bump the epoch.
    /// An existing DAG binding is preserved (the new secret
    /// derives under the same ancestry); callers rotating
    /// for a membership change should prefer
    /// [`Self::rotate_key_bound`] with the post-change
    /// binding so the epoch is bound to the new ancestry.
    ///
    /// # Panics
    /// Panics if the OS random source is unavailable.
    pub fn rotate_key(&mut self) {
        self.rotate_key_bound(None);
    }

    /// Rotate to a fresh random secret and bump the epoch,
    /// deriving the usable key under `binding` when given,
    /// else under the existing binding when there is one,
    /// else legacy raw-key. The binding is pinned for the
    /// new epoch and distributed with the secret to capable
    /// members (see module docs).
    ///
    /// # Panics
    /// Panics if the OS random source is unavailable.
    pub fn rotate_key_bound(&mut self, binding: Option<EpochKeyBinding>) {
        let mut secret = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(&mut *secret)
            .expect("OS random source unavailable");
        let binding = binding.or_else(|| self.epoch_binding.clone());
        self.group_key.zeroize();
        if let Some(old_secret) = &mut self.epoch_secret {
            old_secret.zeroize();
        }
        match binding {
            Some(binding) => {
                self.group_key = Zeroizing::new(crate::conversation_dag::derive_epoch_key(
                    &secret,
                    &binding.dag_conversation_id,
                    &binding.binding,
                ));
                self.epoch_secret = Some(secret);
                self.epoch_binding = Some(binding);
            }
            None => {
                self.group_key = secret;
                self.epoch_secret = None;
                self.epoch_binding = None;
            }
        }
        // Saturate, never wrap/panic: epoch is peer-influenced
        // state, and wrapping to a previously used epoch would
        // make receivers accept a replayed old-epoch key frame.
        // At u32::MAX the key still rotates; only the counter
        // stops, so the group must be recreated to rekey again.
        self.epoch = self.epoch.saturating_add(1);
    }

    /// Encrypt a group message under the current group key.
    ///
    /// # Errors
    ///
    /// Returns an error if encryption fails.
    pub fn encrypt_message(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        encrypt(&self.group_key, plaintext, aad).map_err(MessagingError::Crypto)
    }

    /// Decrypt a group message under the current group key.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails (for example when the
    /// message was encrypted under a rotated-away key).
    pub fn decrypt_message(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        decrypt(&self.group_key, ciphertext, aad).map_err(MessagingError::Crypto)
    }

    /// Encrypt the current group key for one member under that
    /// member's 1:1 ratchet, so it can be sent to them over P2P.
    ///
    /// # Errors
    ///
    /// Returns an error if ratchet encryption fails.
    pub fn distribute_key_for(
        &self,
        member_ratchet: &mut Ratchet,
        aad: &[u8],
    ) -> Result<RatchetMessage> {
        self.distribute_key_for_bound(member_ratchet, aad, false)
    }

    /// The distribution payload for one recipient: bound
    /// form (`magic || secret || binding || dag_id`) only
    /// when this epoch is DAG-bound *and* the recipient
    /// advertised `dag_epoch_key`; otherwise the usable
    /// key raw (legacy 32-byte form every build accepts,
    /// including in a bound epoch — mixed-version groups
    /// share the usable key, old builds just never see the
    /// secret).
    #[must_use]
    pub fn distribution_payload(&self, recipient_bound_capable: bool) -> Zeroizing<Vec<u8>> {
        if recipient_bound_capable
            && let (Some(secret), Some(binding)) = (&self.epoch_secret, &self.epoch_binding)
        {
            let mut payload = Zeroizing::new(Vec::with_capacity(EPOCH_KEY_PAYLOAD_LEN));
            payload.extend_from_slice(EPOCH_KEY_PAYLOAD_MAGIC);
            payload.extend_from_slice(&**secret);
            payload.extend_from_slice(&binding.binding);
            payload.extend_from_slice(binding.dag_conversation_id.as_bytes());
            return payload;
        }
        Zeroizing::new(self.group_key.to_vec())
    }

    /// [`Self::distribute_key_for`] with the recipient's
    /// `dag_epoch_key` capability: capable recipients of a
    /// bound epoch get secret + binding and derive the
    /// usable key; everyone else gets the usable key raw.
    ///
    /// # Errors
    ///
    /// Returns an error if ratchet encryption fails.
    pub fn distribute_key_for_bound(
        &self,
        member_ratchet: &mut Ratchet,
        aad: &[u8],
        recipient_bound_capable: bool,
    ) -> Result<RatchetMessage> {
        let payload = self.distribution_payload(recipient_bound_capable);
        member_ratchet
            .encrypt(&payload, aad)
            .map_err(MessagingError::Crypto)
    }

    /// Distribute the current group key to every member at once.
    ///
    /// On error the messages encrypted before the failure are
    /// lost to the caller while those ratchets already
    /// advanced, which desynchronises those receivers; large
    /// or failure-prone fan-outs must use
    /// [`Self::distribute_key_in_batches`], which returns the
    /// partial messages for sending.
    ///
    /// `member_ratchets` holds one 1:1 ratchet per remaining
    /// member, in the same order as the returned messages, so the
    /// caller can send message `i` to member `i`. The 32-byte key
    /// payload is built once and reused for every member; the work
    /// is one ratchet encryption per member (linear in the group
    /// size), with no per-member re-serialisation of the group
    /// state and no quadratic scan, so 50-member distribution
    /// stays fast.
    ///
    /// # Errors
    ///
    /// Returns an error if any member's ratchet encryption fails.
    pub fn distribute_key_to_all(
        &self,
        member_ratchets: &mut [Ratchet],
        aad: &[u8],
    ) -> Result<Vec<RatchetMessage>> {
        self.distribute_key_to_all_bound(member_ratchets, aad, &[])
    }

    /// [`Self::distribute_key_to_all`] with per-member
    /// `dag_epoch_key` capability (`capable[i]` for member
    /// `i`; missing entries are legacy — the safe form).
    ///
    /// # Errors
    ///
    /// Returns an error if any member's ratchet encryption fails.
    pub fn distribute_key_to_all_bound(
        &self,
        member_ratchets: &mut [Ratchet],
        aad: &[u8],
        capable: &[bool],
    ) -> Result<Vec<RatchetMessage>> {
        let mut out = Vec::with_capacity(member_ratchets.len());
        for (index, ratchet) in member_ratchets.iter_mut().enumerate() {
            let payload = self.distribution_payload(capable.get(index).copied().unwrap_or(false));
            out.push(
                ratchet
                    .encrypt(&payload, aad)
                    .map_err(MessagingError::Crypto)?,
            );
        }
        Ok(out)
    }

    /// Distribute the current group key in batches of
    /// `batch_size` members, returning one result per batch in
    /// order. A failed batch does not stop the later batches: the
    /// caller sends the messages from the successful batches and
    /// retries the failed ones (for example through the app's
    /// best-effort key distributor) instead of losing the whole
    /// distribution to one unreachable member. `batch_size == 0`
    /// is treated as [`KEY_DISTRIBUTION_BATCH_SIZE`].
    ///
    /// A failed batch still carries the messages encrypted before
    /// the failure: `messages.len()` members of that batch got
    /// their key message, and only the members from that index on
    /// still need one. The caller must send those messages — the
    /// ratchet state already advanced for them, so dropping them
    /// would desynchronise the receiver.
    ///
    /// The messages in batch `i` are for
    /// `member_ratchets[i * batch_size .. (i + 1) * batch_size]`,
    /// so the caller can pair each message with its member by
    /// index, exactly as with [`Self::distribute_key_to_all`].
    #[must_use]
    pub fn distribute_key_in_batches(
        &self,
        member_ratchets: &mut [Ratchet],
        aad: &[u8],
        batch_size: usize,
    ) -> Vec<KeyDistributionBatch> {
        self.distribute_key_in_batches_bound(member_ratchets, aad, batch_size, &[])
    }

    /// [`Self::distribute_key_in_batches`] with per-member
    /// `dag_epoch_key` capability, indexed like
    /// `member_ratchets` (missing entries are legacy).
    #[must_use]
    pub fn distribute_key_in_batches_bound(
        &self,
        member_ratchets: &mut [Ratchet],
        aad: &[u8],
        batch_size: usize,
        capable: &[bool],
    ) -> Vec<KeyDistributionBatch> {
        let batch_size = if batch_size == 0 {
            KEY_DISTRIBUTION_BATCH_SIZE
        } else {
            batch_size
        };
        let mut results = Vec::new();
        for (batch_index, chunk) in member_ratchets.chunks_mut(batch_size).enumerate() {
            let mut messages = Vec::with_capacity(chunk.len());
            let mut error = None;
            for (offset, ratchet) in chunk.iter_mut().enumerate() {
                let payload = self.distribution_payload(
                    capable
                        .get(batch_index * batch_size + offset)
                        .copied()
                        .unwrap_or(false),
                );
                match ratchet.encrypt(&payload, aad) {
                    Ok(message) => messages.push(message),
                    Err(crypto_error) => {
                        error = Some(MessagingError::Crypto(crypto_error));
                        break;
                    }
                }
            }
            results.push(KeyDistributionBatch { messages, error });
        }
        results
    }

    /// Number of members in the group.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Decrypt a distributed group key with our 1:1 ratchet for the
    /// member who sent it.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails or the payload is not
    /// exactly 32 bytes.
    pub fn receive_distributed_key(
        msg: &RatchetMessage,
        ratchet: &mut Ratchet,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        Ok(Self::receive_distributed_epoch_key(msg, ratchet, aad)?.usable_key)
    }

    /// Decrypt a distributed epoch key, either form: legacy
    /// bare 32-byte usable key, or DAG-bound
    /// `magic || secret || binding || dag_id`, in which
    /// case the usable key is derived via
    /// `conversation_dag::derive_epoch_key` and the secret
    /// + binding are kept for onward bound redistribution.
    /// Any other shape is refused exactly (never truncated
    /// or guessed), as are all-zero keys/secrets/bindings.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails or the payload
    /// is neither distribution form.
    pub fn receive_distributed_epoch_key(
        msg: &RatchetMessage,
        ratchet: &mut Ratchet,
        aad: &[u8],
    ) -> Result<ReceivedEpochKey> {
        let payload =
            zeroize::Zeroizing::new(ratchet.decrypt(msg, aad).map_err(MessagingError::Crypto)?);
        // Length-check before copying: never clone an
        // attacker-sized payload, and never leave an
        // un-zeroized copy of the key behind.
        if payload.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&payload);
            // An all-zero key is known to everyone: accepting one
            // (buggy or malicious distributor) would make every
            // later group message readable by any outsider.
            if key == [0u8; 32] {
                return Err(MessagingError::Invalid(
                    "distributed group key must not be all zero".into(),
                ));
            }
            return Ok(ReceivedEpochKey::legacy(Zeroizing::new(key)));
        }
        if payload.len() != EPOCH_KEY_PAYLOAD_LEN || !payload.starts_with(EPOCH_KEY_PAYLOAD_MAGIC) {
            return Err(MessagingError::Invalid(
                "distributed group key must be 32 bytes or a DAG-bound epoch-key payload".into(),
            ));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&payload[5..37]);
        let mut binding_hash = [0u8; 32];
        binding_hash.copy_from_slice(&payload[37..69]);
        let dag_id = std::str::from_utf8(&payload[69..EPOCH_KEY_PAYLOAD_LEN])
            .map_err(|_| MessagingError::Invalid("epoch-key DAG id is not UTF-8".into()))?
            .to_string();
        if secret == [0u8; 32] {
            return Err(MessagingError::Invalid(
                "distributed epoch secret must not be all zero".into(),
            ));
        }
        let binding = EpochKeyBinding::new(dag_id, binding_hash)
            .ok_or_else(|| MessagingError::Invalid("epoch-key binding is malformed".into()))?;
        let usable = crate::conversation_dag::derive_epoch_key(
            &secret,
            &binding.dag_conversation_id,
            &binding.binding,
        );
        if usable == [0u8; 32] {
            return Err(MessagingError::Invalid(
                "derived epoch key must not be all zero".into(),
            ));
        }
        Ok(ReceivedEpochKey {
            usable_key: Zeroizing::new(usable),
            epoch_secret: Some(Zeroizing::new(secret)),
            binding: Some(binding),
        })
    }

    /// Install a received epoch key (either form) as this
    /// session's current key, zeroizing what it replaces.
    /// Epoch/roster handling stays the caller's job.
    pub fn install_received(&mut self, received: ReceivedEpochKey) {
        self.group_key.zeroize();
        if let Some(secret) = &mut self.epoch_secret {
            secret.zeroize();
        }
        self.group_key = received.usable_key;
        self.epoch_secret = received.epoch_secret;
        self.epoch_binding = received.binding;
    }

    /// Remove a member and rotate the key, so the removed member
    /// cannot read later messages. Returns `false` without
    /// rotating when the peer is not a member: a replayed or
    /// stale removal must not fork the epoch/key away from the
    /// rest of the group.
    pub fn remove_member(&mut self, peer_id: &str) -> bool {
        self.remove_member_bound(peer_id, None)
    }

    /// [`Self::remove_member`] rotating under the
    /// post-removal DAG `binding` when supplied.
    pub fn remove_member_bound(&mut self, peer_id: &str, binding: Option<EpochKeyBinding>) -> bool {
        if !self.members.iter().any(|m| m == peer_id) {
            return false;
        }
        self.members.retain(|m| m != peer_id);
        self.rotate_key_bound(binding);
        true
    }

    /// Drop a member from the roster WITHOUT rotating: used
    /// by non-rotator members when someone leaves — the one
    /// designated rotator rotates and distributes the new
    /// key, and a second local rotation at the same epoch
    /// would fork it. The leaver is excluded from fan-out
    /// immediately either way.
    pub fn forget_member(&mut self, peer_id: &str) -> bool {
        let before = self.members.len();
        self.members.retain(|m| m != peer_id);
        self.members.len() != before
    }

    /// Add a member and rotate the key, so the new member cannot
    /// read earlier messages. Returns `false` without rotating
    /// for an empty id or an existing member: a replayed add
    /// must not fork the epoch/key.
    pub fn add_member(&mut self, peer_id: &str) -> bool {
        self.add_member_bound(peer_id, None)
    }

    /// [`Self::add_member`] rotating under the post-add
    /// DAG `binding` when supplied.
    pub fn add_member_bound(&mut self, peer_id: &str, binding: Option<EpochKeyBinding>) -> bool {
        if !crate::roles::valid_peer_id(peer_id) || self.members.iter().any(|m| m == peer_id) {
            return false;
        }
        self.members.push(peer_id.to_string());
        self.rotate_key_bound(binding);
        true
    }

    /// Replace a member with their key-rotation successor and
    /// rotate the key once: the predecessor endpoint cannot
    /// read later messages, and the successor cannot read
    /// earlier ones under the old epoch. Returns `false`
    /// (no rotation) when the predecessor is not a member.
    /// When both are already members the predecessor is
    /// simply removed, still with one rotation.
    pub fn replace_member(&mut self, old_peer_id: &str, new_peer_id: &str) -> bool {
        self.replace_member_bound(old_peer_id, new_peer_id, None)
    }

    /// [`Self::replace_member`] rotating under `binding`
    /// when supplied (identity succession usually leaves
    /// the DAG ancestry unchanged, so the existing binding
    /// is preserved when none is supplied).
    pub fn replace_member_bound(
        &mut self,
        old_peer_id: &str,
        new_peer_id: &str,
        binding: Option<EpochKeyBinding>,
    ) -> bool {
        if old_peer_id == new_peer_id
            || !crate::roles::valid_peer_id(new_peer_id)
            || !self.members.iter().any(|m| m == old_peer_id)
        {
            return false;
        }
        let successor_present = self.members.iter().any(|m| m == new_peer_id);
        let mut replaced = false;
        // HashSet dedupe: a linear `contains` scan per member
        // is quadratic on an unlimited-size roster.
        let mut seen = std::collections::HashSet::new();
        let mut members = Vec::with_capacity(self.members.len());
        for member in std::mem::take(&mut self.members) {
            if member == old_peer_id {
                if !successor_present && !replaced {
                    seen.insert(new_peer_id.to_string());
                    members.push(new_peer_id.to_string());
                    replaced = true;
                }
            } else if seen.insert(member.clone()) {
                members.push(member);
            }
        }
        self.members = members;
        self.rotate_key_bound(binding);
        true
    }
}

/// One batch of a batched group-key distribution (see
/// [`GroupSession::distribute_key_in_batches`]).
#[derive(Debug)]
pub struct KeyDistributionBatch {
    /// Ratchet-encrypted copies of the group key, one per member
    /// of this batch that was reached, in batch order. When
    /// `error` is set, these are the members encrypted before the
    /// failure; they must still be sent.
    pub messages: Vec<RatchetMessage>,
    /// The encryption error that stopped this batch, if any. The
    /// member at index `messages.len()` of the batch is the one
    /// that failed; later batches are unaffected.
    pub error: Option<MessagingError>,
}

impl KeyDistributionBatch {
    /// Whether every member of this batch got a key message.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// A stored group-key distribution record (for the app to persist).
#[derive(Clone, Debug)]
pub struct GroupKeyDistribution {
    /// Group the key belongs to.
    pub group_id: Uuid,
    /// Epoch the key belongs to.
    pub epoch: u32,
    /// Member the key was sent to.
    pub member_id: String,
    /// Unix millis of distribution.
    pub created_millis: u64,
}

impl GroupKeyDistribution {
    /// Record a distribution for `member_id` at the session's epoch.
    #[must_use]
    pub fn new(group_id: Uuid, epoch: u32, member_id: String) -> Self {
        Self {
            group_id,
            epoch,
            member_id,
            created_millis: now_millis(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn ratchet_pair() -> (Ratchet, Ratchet) {
        let a_secret = StaticSecret::random_from_rng(&mut rand::rand_core::UnwrapErr(SysRng));
        let b_secret = StaticSecret::random_from_rng(&mut rand::rand_core::UnwrapErr(SysRng));
        let a_pub = *PublicKey::from(&a_secret).as_bytes();
        let b_pub = *PublicKey::from(&b_secret).as_bytes();
        let shared = [7u8; 32];
        (
            Ratchet::new_initiator(&shared, a_secret, b_pub).unwrap(),
            Ratchet::new_responder(&shared, b_secret, a_pub).unwrap(),
        )
    }

    #[test]
    fn group_message_signing_bytes_bind_every_field() {
        let group = Uuid::now_v7();
        let message = Uuid::now_v7();
        let base = group_message_signing_bytes(group, 3, "alice", message, 1_700_000_000_000, "hi");
        // Deterministic, and every field is bound: a
        // signature cannot be spliced onto another group,
        // epoch, sender, message, time or text.
        assert_eq!(
            base,
            group_message_signing_bytes(group, 3, "alice", message, 1_700_000_000_000, "hi")
        );
        assert_ne!(
            base,
            group_message_signing_bytes(
                Uuid::now_v7(),
                3,
                "alice",
                message,
                1_700_000_000_000,
                "hi"
            )
        );
        assert_ne!(
            base,
            group_message_signing_bytes(group, 4, "alice", message, 1_700_000_000_000, "hi")
        );
        assert_ne!(
            base,
            group_message_signing_bytes(group, 3, "mallory", message, 1_700_000_000_000, "hi")
        );
        assert_ne!(
            base,
            group_message_signing_bytes(group, 3, "alice", Uuid::now_v7(), 1_700_000_000_000, "hi")
        );
        assert_ne!(
            base,
            group_message_signing_bytes(group, 3, "alice", message, 1_700_000_000_001, "hi")
        );
        assert_ne!(
            base,
            group_message_signing_bytes(group, 3, "alice", message, 1_700_000_000_000, "bye")
        );
        // Length prefixes: field-boundary aliasing
        // ("al"+"icehi" vs "alice"+"hi") cannot collide.
        assert_ne!(
            group_message_signing_bytes(group, 3, "al", message, 1, "icehi"),
            group_message_signing_bytes(group, 3, "alice", message, 1, "hi")
        );
        // V2 binds the comment target and never aliases v1:
        // flipping a post into a comment (or onto another
        // post) changes the signed bytes.
        let post = Uuid::now_v7();
        let comment =
            group_message_signing_bytes_v2(group, 3, "alice", message, 1, "hi", Some(post));
        assert_ne!(comment, base);
        assert_ne!(
            comment,
            group_message_signing_bytes_v2(group, 3, "alice", message, 1, "hi", None)
        );
        assert_ne!(
            comment,
            group_message_signing_bytes_v2(
                group,
                3,
                "alice",
                message,
                1,
                "hi",
                Some(Uuid::now_v7())
            )
        );
    }

    #[test]
    fn group_send_receive_round_trip() {
        let group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let ct = group.encrypt_message(b"hello group", b"group aad").unwrap();
        assert_eq!(
            group.decrypt_message(&ct, b"group aad").unwrap(),
            b"hello group"
        );
        assert!(group.decrypt_message(&ct, b"wrong aad").is_err());
    }

    #[test]
    fn rekey_on_removal_blocks_old_key() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let old_key = group.group_key.clone();
        let old_epoch = group.epoch;
        let before = group.encrypt_message(b"before removal", b"aad").unwrap();
        group.remove_member("bob");
        assert_eq!(group.epoch, old_epoch + 1);
        assert_ne!(group.group_key, old_key);
        assert!(!group.members.contains(&"bob".to_string()));
        // The old key cannot decrypt messages sent after the rotation.
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&old_key, &after, b"aad").is_err());
        // And the new session still decrypts its own messages.
        assert_eq!(
            group.decrypt_message(&after, b"aad").unwrap(),
            b"after removal"
        );
        // The pre-removal message still decrypts under the old key.
        assert_eq!(
            decrypt(&old_key, &before, b"aad").unwrap(),
            b"before removal"
        );
    }

    #[test]
    fn add_member_rotates_key() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into()]);
        let old_key = group.group_key.clone();
        group.add_member("carol");
        assert_ne!(group.group_key, old_key);
        assert!(group.members.contains(&"carol".to_string()));
        assert_eq!(group.epoch, 1);
    }

    #[test]
    fn replace_member_rotates_once_and_dedupes() {
        let mut group = GroupSession::new(
            Uuid::now_v7(),
            vec!["alice".into(), "old".into(), "bob".into()],
        );
        let old_key = group.group_key.clone();
        assert!(group.replace_member("old", "new"));
        assert_eq!(group.members, vec!["alice", "new", "bob"]);
        assert_eq!(group.epoch, 1);
        assert_ne!(group.group_key, old_key);
        // Predecessor gone: replay is a no-op, no rotation.
        assert!(!group.replace_member("old", "new"));
        assert_eq!(group.epoch, 1);
        // Both present: predecessor removed, successor kept once.
        let mut both = GroupSession::new(Uuid::now_v7(), vec!["old".into(), "new".into()]);
        assert!(both.replace_member("old", "new"));
        assert_eq!(both.members, vec!["new"]);
        assert_eq!(both.epoch, 1);
    }

    #[test]
    fn key_distribution_via_ratchets() {
        let (mut alice_ratchet, mut bob_ratchet) = ratchet_pair();
        let group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let distributed = group
            .distribute_key_for(&mut alice_ratchet, b"group key")
            .unwrap();
        let received =
            GroupSession::receive_distributed_key(&distributed, &mut bob_ratchet, b"group key")
                .unwrap();
        assert_eq!(received, group.group_key);
        // Bob can now decrypt group messages with the received key.
        let ct = group.encrypt_message(b"welcome bob", b"aad").unwrap();
        assert_eq!(decrypt(&received, &ct, b"aad").unwrap(), b"welcome bob");
    }

    /// Build `n` member ratchet pairs: the sender holds the
    /// initiator half for each member, the member holds the
    /// responder half.
    fn ratchet_pairs(n: usize) -> (Vec<Ratchet>, Vec<Ratchet>) {
        let mut senders = Vec::with_capacity(n);
        let mut receivers = Vec::with_capacity(n);
        for _ in 0..n {
            let (sender, receiver) = ratchet_pair();
            senders.push(sender);
            receivers.push(receiver);
        }
        (senders, receivers)
    }

    fn member_names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("member-{i:02}")).collect()
    }

    /// Distribute the session key to all members and check every
    /// member receives the session key and can decrypt a group
    /// message with it. Returns the received keys, one per member.
    fn distribute_to_all_and_check(
        group: &GroupSession,
        senders: &mut [Ratchet],
        receivers: &mut [Ratchet],
    ) -> Vec<[u8; 32]> {
        let distributed = group.distribute_key_to_all(senders, b"group key").unwrap();
        assert_eq!(distributed.len(), receivers.len());
        let mut keys = Vec::with_capacity(receivers.len());
        for (msg, receiver) in distributed.iter().zip(receivers.iter_mut()) {
            let key = GroupSession::receive_distributed_key(msg, receiver, b"group key").unwrap();
            assert_eq!(*key, *group.group_key);
            keys.push(*key);
        }
        let ct = group.encrypt_message(b"hello everyone", b"aad").unwrap();
        for key in &keys {
            assert_eq!(decrypt(key, &ct, b"aad").unwrap(), b"hello everyone");
        }
        keys
    }

    #[test]
    fn ten_member_group_distribute_send_receive_and_removal() {
        let members = member_names(10);
        let mut group = GroupSession::new(Uuid::now_v7(), members.clone());
        assert_eq!(group.member_count(), 10);
        let (mut senders, mut receivers) = ratchet_pairs(10);
        let keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(keys.len(), 10);
        // Remove one member: the key rotates, the remaining
        // members get the new key, and the removed member's old
        // key cannot decrypt messages sent after the rotation.
        let removed_key = keys[4];
        group.remove_member("member-04");
        assert_eq!(group.member_count(), 9);
        assert!(!group.members.contains(&"member-04".to_string()));
        senders.remove(4);
        receivers.remove(4);
        let new_keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(new_keys.len(), 9);
        assert!(new_keys.iter().all(|k| *k != removed_key));
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&removed_key, &after, b"aad").is_err());
        assert_eq!(
            group.decrypt_message(&after, b"aad").unwrap(),
            b"after removal"
        );
    }

    #[test]
    fn fifty_member_group_key_distribution_stress() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let members = member_names(50);
        let mut group = GroupSession::new(Uuid::now_v7(), members);
        assert_eq!(group.member_count(), 50);
        let (mut senders, mut receivers) = ratchet_pairs(50);
        let keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(keys.len(), 50);
        // Remove one member and rekey: the other 49 get the new
        // key and the removed member is locked out of new traffic.
        let removed_key = keys[25];
        group.remove_member("member-25");
        assert_eq!(group.member_count(), 49);
        senders.remove(25);
        receivers.remove(25);
        let new_keys = distribute_to_all_and_check(&group, &mut senders, &mut receivers);
        assert_eq!(new_keys.len(), 49);
        let after = group.encrypt_message(b"after removal", b"aad").unwrap();
        assert!(decrypt(&removed_key, &after, b"aad").is_err());
        let elapsed = started.elapsed();
        eprintln!(
            "50-member group: key distribution to 50 members, group message, \
             removal + rekey to 49 members took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "50-member group work took {elapsed:?}, over the 30s budget"
        );
    }

    #[test]
    fn batched_distribution_matches_unbatched_and_isolates_failures() {
        let members = member_names(25);
        let group = GroupSession::new(Uuid::now_v7(), members);
        let (mut senders, mut receivers) = ratchet_pairs(25);
        let batches = group.distribute_key_in_batches(&mut senders, b"group key", 10);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].messages.len(), 10);
        assert_eq!(batches[1].messages.len(), 10);
        assert_eq!(batches[2].messages.len(), 5);
        assert!(batches.iter().all(KeyDistributionBatch::is_ok));
        let mut received = 0;
        for (batch, chunk) in batches.iter().zip(receivers.chunks_mut(10)) {
            for (msg, receiver) in batch.messages.iter().zip(chunk.iter_mut()) {
                let key =
                    GroupSession::receive_distributed_key(msg, receiver, b"group key").unwrap();
                assert_eq!(key, group.group_key);
                received += 1;
            }
        }
        assert_eq!(received, 25);
        // batch_size 0 falls back to the default batch size.
        let (mut senders, _) = ratchet_pairs(25);
        let batches = group.distribute_key_in_batches(&mut senders, b"group key", 0);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0].messages.len(), KEY_DISTRIBUTION_BATCH_SIZE);
    }

    #[test]
    fn two_hundred_member_group_key_distribution() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let members = member_names(200);
        validate_member_count(members.len()).unwrap();
        let group = GroupSession::new(Uuid::now_v7(), members);
        assert_eq!(group.member_count(), 200);
        let (mut senders, mut receivers) = ratchet_pairs(200);
        let batches = group.distribute_key_in_batches(
            &mut senders,
            b"group key",
            KEY_DISTRIBUTION_BATCH_SIZE,
        );
        assert_eq!(batches.len(), 20);
        assert!(batches.iter().all(KeyDistributionBatch::is_ok));
        let total: usize = batches.iter().map(|batch| batch.messages.len()).sum();
        assert_eq!(total, 200);
        for (batch, chunk) in batches.iter().zip(receivers.chunks_mut(10)) {
            for (msg, receiver) in batch.messages.iter().zip(chunk.iter_mut()) {
                let key =
                    GroupSession::receive_distributed_key(msg, receiver, b"group key").unwrap();
                assert_eq!(key, group.group_key);
            }
        }
        let ct = group.encrypt_message(b"hello two hundred", b"aad").unwrap();
        assert_eq!(
            group.decrypt_message(&ct, b"aad").unwrap(),
            b"hello two hundred"
        );
        let elapsed = started.elapsed();
        eprintln!("200-member group: batched key distribution to 200 members took {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(30),
            "200-member group distribution took {elapsed:?}, over the 30s budget"
        );
    }

    #[test]
    fn member_count_has_no_fixed_limit() {
        assert!(validate_member_count(0).is_ok());
        assert!(validate_member_count(200).is_ok());
        assert!(validate_member_count(100_000).is_ok());
    }

    #[test]
    fn member_list_paging() {
        let members = member_names(120);
        assert_eq!(member_page_count(120, MEMBER_PAGE_SIZE), 3);
        assert_eq!(member_page_count(0, MEMBER_PAGE_SIZE), 0);
        assert_eq!(member_page_count(120, 0), 0);
        let first = member_page(&members, 0, MEMBER_PAGE_SIZE);
        assert_eq!(first.len(), 50);
        assert_eq!(first[0], "member-00");
        let last = member_page(&members, 2, MEMBER_PAGE_SIZE);
        assert_eq!(last.len(), 20);
        assert_eq!(last[19], "member-119");
        assert_eq!(member_page(&members, 3, MEMBER_PAGE_SIZE).len(), 0);
        assert_eq!(member_page(&members, 0, 0).len(), 0);
        assert_eq!(
            page_of_member(&members, "member-00", MEMBER_PAGE_SIZE),
            Some(0)
        );
        assert_eq!(
            page_of_member(&members, "member-49", MEMBER_PAGE_SIZE),
            Some(0)
        );
        assert_eq!(
            page_of_member(&members, "member-50", MEMBER_PAGE_SIZE),
            Some(1)
        );
        assert_eq!(
            page_of_member(&members, "member-119", MEMBER_PAGE_SIZE),
            Some(2)
        );
        assert_eq!(page_of_member(&members, "nobody", MEMBER_PAGE_SIZE), None);
        assert_eq!(page_of_member(&members, "member-00", 0), None);
    }
    #[test]
    fn replayed_add_remove_do_not_rotate_and_epoch_saturates() {
        let mut group = GroupSession::new(
            Uuid::now_v7(),
            vec!["alice".into(), "alice".into(), String::new(), "bob".into()],
        );
        assert_eq!(group.members, vec!["alice", "bob"]);
        let key = group.group_key.clone();
        assert!(!group.add_member("alice"));
        assert!(!group.add_member(""));
        assert!(!group.remove_member("mallory"));
        assert_eq!(group.epoch, 0);
        assert_eq!(group.group_key, key);
        assert!(group.remove_member("bob"));
        assert_eq!(group.epoch, 1);
        group.epoch = u32::MAX;
        group.rotate_key();
        assert_eq!(group.epoch, u32::MAX);
    }

    #[test]
    fn zero_distributed_key_is_refused() {
        let (mut alice_ratchet, mut bob_ratchet) = ratchet_pair();
        let msg = alice_ratchet.encrypt(&[0u8; 32], b"group key").unwrap();
        assert!(
            GroupSession::receive_distributed_key(&msg, &mut bob_ratchet, b"group key").is_err()
        );
    }

    fn binding(byte: u8) -> EpochKeyBinding {
        EpochKeyBinding::new("ab".repeat(32), [byte; 32]).unwrap()
    }

    #[test]
    fn bound_epoch_derives_usable_key_and_mixed_distribution_shares_it() {
        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into(), "bob".into()]);
        let secret = *group.group_key;
        assert!(group.bind_epoch_key(binding(1)));
        // Usable key is the DAG derivation, not the secret.
        assert_eq!(
            *group.group_key,
            crate::conversation_dag::derive_epoch_key(&secret, &"ab".repeat(32), &[1u8; 32])
        );
        assert_ne!(*group.group_key, secret);
        // Re-binding identically is a no-op; differently is
        // refused without forking the usable key.
        assert!(group.bind_epoch_key(binding(1)));
        assert!(!group.bind_epoch_key(binding(2)));
        assert_eq!(group.epoch_binding, Some(binding(1)));

        // Capable recipient: secret+binding payload, derives
        // the same usable key, keeps both for redistribution.
        let (mut send, mut recv) = ratchet_pair();
        let msg = group
            .distribute_key_for_bound(&mut send, b"group key", true)
            .unwrap();
        let received =
            GroupSession::receive_distributed_epoch_key(&msg, &mut recv, b"group key").unwrap();
        assert_eq!(received.usable_key, group.group_key);
        assert_eq!(received.epoch_secret.as_deref(), Some(&secret));
        assert_eq!(received.binding, Some(binding(1)));
        let ct = group.encrypt_message(b"bound hello", b"aad").unwrap();
        assert_eq!(
            decrypt(&received.usable_key, &ct, b"aad").unwrap(),
            b"bound hello"
        );

        // Legacy recipient of the same bound epoch: usable
        // key raw in the original 32-byte form, same key,
        // no secret/binding — old builds share the epoch.
        let (mut send, mut recv) = ratchet_pair();
        let msg = group
            .distribute_key_for_bound(&mut send, b"group key", false)
            .unwrap();
        let legacy =
            GroupSession::receive_distributed_epoch_key(&msg, &mut recv, b"group key").unwrap();
        assert_eq!(legacy.usable_key, group.group_key);
        assert!(legacy.epoch_secret.is_none() && legacy.binding.is_none());
        assert_eq!(group.distribution_payload(false).len(), 32);
        assert_eq!(
            group.distribution_payload(true).len(),
            EPOCH_KEY_PAYLOAD_LEN
        );
    }

    #[test]
    fn bound_rotation_changes_binding_and_locks_out_removed_member() {
        let mut group = GroupSession::new(
            Uuid::now_v7(),
            vec!["alice".into(), "bob".into(), "carol".into()],
        );
        assert!(group.bind_epoch_key(binding(1)));
        let old_usable = group.group_key.clone();
        let old_secret = group.epoch_secret.clone().unwrap();
        // Removal rotates under the post-removal binding:
        // new secret, new derivation; neither the old
        // usable key nor old secret+binding derives it.
        assert!(group.remove_member_bound("carol", Some(binding(2))));
        assert_eq!(group.epoch, 1);
        assert_eq!(group.epoch_binding, Some(binding(2)));
        assert_ne!(group.group_key, old_usable);
        assert_ne!(group.epoch_secret.as_deref(), Some(&*old_secret));
        let after = group.encrypt_message(b"after", b"aad").unwrap();
        assert!(decrypt(&old_usable, &after, b"aad").is_err());
        // Replayed removal does not rotate or rebind.
        assert!(!group.remove_member_bound("carol", Some(binding(3))));
        assert_eq!(group.epoch, 1);
        assert_eq!(group.epoch_binding, Some(binding(2)));
        // Plain rotation preserves the binding, new secret.
        let secret_before = group.epoch_secret.clone().unwrap();
        group.rotate_key();
        assert_eq!(group.epoch_binding, Some(binding(2)));
        assert_ne!(group.epoch_secret.as_deref(), Some(&*secret_before));
        assert_eq!(
            *group.group_key,
            crate::conversation_dag::derive_epoch_key(
                group.epoch_secret.as_ref().unwrap(),
                &"ab".repeat(32),
                &[2u8; 32]
            )
        );
        // Add under a fresh binding.
        assert!(group.add_member_bound("dave", Some(binding(4))));
        assert_eq!(group.epoch_binding, Some(binding(4)));
    }

    #[test]
    fn malformed_bound_payloads_are_refused_exactly() {
        // Binding validation.
        assert!(EpochKeyBinding::new("xyz".into(), [1u8; 32]).is_none());
        assert!(EpochKeyBinding::new("AB".repeat(32), [1u8; 32]).is_none());
        assert!(EpochKeyBinding::new("ab".repeat(32), [0u8; 32]).is_none());

        let mut group = GroupSession::new(Uuid::now_v7(), vec!["alice".into()]);
        assert!(group.bind_epoch_key(binding(1)));
        let good = group.distribution_payload(true).to_vec();
        for (name, payload) in [
            ("truncated", good[..100].to_vec()),
            ("extended", [good.clone(), vec![0]].concat()),
            ("bad magic", {
                let mut p = good.clone();
                p[0] = b'X';
                p
            }),
            ("zero secret", {
                let mut p = good.clone();
                p[5..37].fill(0);
                p
            }),
            ("zero binding", {
                let mut p = good.clone();
                p[37..69].fill(0);
                p
            }),
            ("bad dag id", {
                let mut p = good.clone();
                p[69..].fill(b'Z');
                p
            }),
            ("33 bytes", vec![7u8; 33]),
        ] {
            let (mut send, mut recv) = ratchet_pair();
            let msg = send.encrypt(&payload, b"group key").unwrap();
            assert!(
                GroupSession::receive_distributed_epoch_key(&msg, &mut recv, b"group key").is_err(),
                "{name} must be refused"
            );
        }
        // Debug never prints secret or usable key.
        let shown = format!("{group:?}");
        assert!(shown.contains("epoch_bound: true"), "{shown}");
        assert!(
            !shown.contains(&format!("{:?}", group.epoch_secret)),
            "{shown}"
        );
    }

    #[test]
    fn bound_batched_distribution_mixes_forms_per_member() {
        let mut group = GroupSession::new(Uuid::now_v7(), member_names(4));
        assert!(group.bind_epoch_key(binding(9)));
        let (mut senders, mut receivers) = ratchet_pairs(4);
        let capable = [true, false, true, false];
        let batches =
            group.distribute_key_in_batches_bound(&mut senders, b"group key", 3, &capable);
        assert_eq!(batches.len(), 2);
        let mut index = 0;
        for batch in &batches {
            for msg in &batch.messages {
                let received = GroupSession::receive_distributed_epoch_key(
                    msg,
                    &mut receivers[index],
                    b"group key",
                )
                .unwrap();
                assert_eq!(received.usable_key, group.group_key, "member {index}");
                assert_eq!(received.binding.is_some(), capable[index], "member {index}");
                index += 1;
            }
        }
        assert_eq!(index, 4);
    }

    #[test]
    fn debug_never_prints_group_key() {
        let session = GroupSession::new(Uuid::new_v4(), vec!["a".to_string()]);
        let shown = format!("{session:?}");
        assert!(shown.contains("[redacted]"), "{shown}");
        assert!(
            !shown.contains(&format!("{:?}", session.group_key)),
            "{shown}"
        );
    }
}
