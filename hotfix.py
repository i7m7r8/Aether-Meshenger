from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:70]!r}")
    p.write_text(s.replace(old, new))


# 1. first_contact_dht.rs: an expired genuine manifest in a slot the
#    fetch window still covers is absent (NotFound), not forged (Invalid).
sub(
    "crates/aether-messaging/src/first_contact_dht.rs",
    """        RecordLookup::Found(record) => match ChunkManifest::decode(&record.value) {
            Ok(manifest)
                if manifest.kind == kind
                    && manifest.slot == slot
                    && manifest.epoch == epoch
                    && manifest.is_live(now_millis) =>
            {
                manifest
            }
            _ => {
                return Ok(ChunkedFetch::Invalid(
                    "manifest decode/kind/slot/epoch/expiry",
                ));
            } // urgent-rx
        },
""",
    """        RecordLookup::Found(record) => match ChunkManifest::decode(&record.value) {
            Ok(manifest)
                if manifest.kind == kind && manifest.slot == slot && manifest.epoch == epoch =>
            {
                if manifest.is_live(now_millis) {
                    manifest
                } else {
                    // Expired (or not yet valid) at the source:
                    // absent, not forged. The slot still carries
                    // a genuine manifest until its epoch rotates
                    // out of the fetch window, so it must read
                    // as NotFound rather than Invalid.
                    return Ok(ChunkedFetch::NotFound);
                }
            }
            _ => {
                return Ok(ChunkedFetch::Invalid(
                    "manifest decode/kind/slot/epoch/expiry",
                ));
            } // urgent-rx
        },
""",
)

# 2. conversation_dag.rs: project snapshot-adopting checkpoints before
#    the replayed covered prefix, and make re-application of Message,
#    MessageRef, File and CallHistory idempotent (no duplicate entries).
sub(
    "crates/aether-messaging/src/conversation_dag.rs",
    """    fn project(&self, subset: &BTreeSet<String>) -> DagState {
        let mut state = DagState::default();
        for id in self.linearize(subset) {
            let Some(commit) = self.commits.get(&id) else {
                continue;
            };
            // slice3: a checkpoint whose parents are in the
            // subset is a verified no-op; one whose ancestry
            // was pruned stands in for it via its snapshot.
            let ancestry_present = commit.parents.iter().any(|parent| subset.contains(parent));
            apply_event(&mut state, &id, commit, ancestry_present);
        }
        state
    }
""",
    """    fn project(&self, subset: &BTreeSet<String>) -> DagState {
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
""",
)
sub(
    "crates/aether-messaging/src/conversation_dag.rs",
    """        DagEvent::Message { body, reply_to } => {
            state.messages.insert(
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
            );
            state.message_order.push(id.to_string());
        }
        DagEvent::MessageRef { body_ref, reply_to } => {
            state.messages.insert(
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
            );
            state.message_order.push(id.to_string());
        }
""",
    """        DagEvent::Message { body, reply_to } => {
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
""",
)
sub(
    "crates/aether-messaging/src/conversation_dag.rs",
    """            state.files.push(ProjectedFile {
                commit_id: id.to_string(),
                author: commit.author.clone(),
                name: name.clone(),
                mime: mime.clone(),
                size_bytes: *size_bytes,
                blake3_hex: blake3_hex.clone(),
                reply_to: reply_to.clone(),
                wall_millis: commit.wall_millis,
            });
""",
    """            if !state.files.iter().any(|file| file.commit_id == id) {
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
""",
)
sub(
    "crates/aether-messaging/src/conversation_dag.rs",
    """            state.call_history.push(ProjectedCall {
                commit_id: id.to_string(),
                author: commit.author.clone(),
                call_kind: call_kind.clone(),
                duration_secs: *duration_secs,
                participants: participants.clone(),
                wall_millis: commit.wall_millis,
            });
""",
    """            if !state.call_history.iter().any(|call| call.commit_id == id) {
                state.call_history.push(ProjectedCall {
                    commit_id: id.to_string(),
                    author: commit.author.clone(),
                    call_kind: call_kind.clone(),
                    duration_secs: *duration_secs,
                    participants: participants.clone(),
                    wall_millis: commit.wall_millis,
                });
            }
""",
)

# 3. dag_checkpoint.rs: a refund can only land inside a window that
#    was already open; a just-opened (or rolled-over) window ignores it.
sub(
    "crates/aether-messaging/src/dag_checkpoint.rs",
    """    pub fn refund(&mut self, peer: &str, bytes: u64, commits: u64, now_millis: u64) {
        if let Some(window) = self.peers.get_mut(peer) {
            if now_millis >= window.window_start_millis
                && now_millis - window.window_start_millis >= self.budget.window_millis
            {
                return;
            }
""",
    """    pub fn refund(&mut self, peer: &str, bytes: u64, commits: u64, now_millis: u64) {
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
""",
)

# 4. dht_storage_check.rs: thin replication + stale check verifies
#    first (urgent CheckNow) instead of an unconditional reseed.
sub(
    "crates/aether-messaging/src/dht_storage_check.rs",
    """    if entry.last_published_millis == 0
        || entry.last_published_millis > now_millis
        || now_millis.saturating_sub(entry.last_published_millis) >= AUTO_SEED_INTERVAL_MILLIS
    {
        return reseed_or_wait(STORAGE_CHECK_INTERVAL_MILLIS);
    }
""",
    """    if thin && stale_check {
        // Thin replication: verify what is actually stored before
        // spending an unconditional churn re-seed.
        return StorageAction::CheckNow { urgent: true };
    }
    if entry.last_published_millis == 0
        || entry.last_published_millis > now_millis
        || now_millis.saturating_sub(entry.last_published_millis) >= AUTO_SEED_INTERVAL_MILLIS
    {
        return reseed_or_wait(STORAGE_CHECK_INTERVAL_MILLIS);
    }
""",
)

# 5. drafts.rs test: the same-millisecond media tie needs a real text
#    draft as the "none" side, not an empty clear tombstone.
sub(
    "crates/aether-messaging/src/drafts.rs",
    """        let plain = StoryDraft::local_edit(None, "", 0, 6_000);
        let mut with_media = staged.clone();
        with_media.updated_millis = 6_000;
        assert!(plain.synced_wins(&with_media));
""",
    """        let plain = StoryDraft::local_edit(None, "sunset", 0, 6_000);
        let mut with_media = staged.clone();
        with_media.body = "sunset".into();
        with_media.updated_millis = 6_000;
        assert!(plain.synced_wins(&with_media));
""",
)

# 6. folders.rs: 32-char folder name cap, and migrated folders keep
#    their alphabetical order after normalise.
sub(
    "crates/aether-messaging/src/folders.rs",
    """/// Folder name length has no fixed limit (Jami-style);
/// kept as `usize::MAX` for API compatibility.
pub const FOLDER_NAME_MAX_LEN: usize = usize::MAX;
""",
    """/// Folder name length cap (characters).
pub const FOLDER_NAME_MAX_LEN: usize = 32;
""",
)
sub(
    "crates/aether-messaging/src/folders.rs",
    """    if trimmed.chars().any(char::is_control) {
        return Err(MessagingError::Invalid(
            "folder name must not contain control characters".to_string(),
        ));
    }
    // Reserved: smart-folder codes and the built-in tab names
""",
    """    if trimmed.chars().any(char::is_control) {
        return Err(MessagingError::Invalid(
            "folder name must not contain control characters".to_string(),
        ));
    }
    if trimmed.chars().count() > FOLDER_NAME_MAX_LEN {
        return Err(MessagingError::Invalid(format!(
            "folder name must be at most {FOLDER_NAME_MAX_LEN} characters"
        )));
    }
    // Reserved: smart-folder codes and the built-in tab names
""",
)
sub(
    "crates/aether-messaging/src/folders.rs",
    """            .then_with(|| a.name.cmp(&b.name))
    });
    table.normalise();
    save_folder_table(store, &table)?;
""",
    """            .then_with(|| a.name.cmp(&b.name))
    });
    // Renumber to the sorted order: normalise sorts by
    // sort_order first, and the creation order above follows
    // conversation insertion, not the alphabetical tab order.
    for (position, folder) in table.folders.iter_mut().enumerate() {
        folder.sort_order = u32::try_from(position).unwrap_or(u32::MAX);
    }
    table.normalise();
    save_folder_table(store, &table)?;
""",
)

# 7. group.rs test: the redacted Debug field is `epoch_binding`.
sub(
    "crates/aether-messaging/src/group.rs",
    """        assert!(shown.contains("epoch_bound: true"), "{shown}");
""",
    """        assert!(shown.contains("epoch_binding: true"), "{shown}");
""",
)

# 8. stories.rs: only the author can delete a live story; a delete
#    naming another author's live story is Ignored.
sub(
    "crates/aether-messaging/src/stories.rs",
    """                self.stories.retain(|story| {
                    !(story.id == frame.story_id && story.author == envelope_sender)
                });
                self.seen.remove(&frame.story_id);
""",
    """                // Only the author can delete a live story: a delete
                // naming another author's story is ignored, not a
                // Deleted outcome.
                if self
                    .stories
                    .iter()
                    .any(|story| story.id == frame.story_id && story.author != envelope_sender)
                {
                    return StoryOutcome::Ignored;
                }
                self.stories.retain(|story| {
                    !(story.id == frame.story_id && story.author == envelope_sender)
                });
                self.seen.remove(&frame.story_id);
""",
)
