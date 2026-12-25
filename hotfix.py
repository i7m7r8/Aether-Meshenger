from pathlib import Path


def sub(path, old, new):
    p = Path(path)
    s = p.read_text()
    n = s.count(old)
    if n != 1:
        raise SystemExit(f"{path}: expected 1 match, got {n}: {old[:70]!r}")
    p.write_text(s.replace(old, new))


# 1. contact_presence.rs: manual_map -> map
sub(
    "crates/aether-app/src/contact_presence.rs",
    """        result = match heal_book_state(result, Some((entry.1, entry.2))) {
            Some(state) => Some((state, result.map_or(entry.2, |(_, at)| at.max(entry.2)))),
            None => None,
        };
""",
    """        result = heal_book_state(result, Some((entry.1, entry.2)))
            .map(|state| (state, result.map_or(entry.2, |(_, at)| at.max(entry.2))));
""",
)

# 2. dht_mailbox_app.rs: move static item to the top of the function body
sub(
    "crates/aether-app/src/dht_mailbox_app.rs",
    """    static MAILBOX_LAST_REWOUND: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(usize::MAX);
    if hits.is_empty() {
""",
    """    if hits.is_empty() {
""",
)
sub(
    "crates/aether-app/src/dht_mailbox_app.rs",
    """    }
    let now = now_millis();
    let epoch = mailbox_epoch(now);
    // Persisted refused backoff in before any fetch
""",
    """    }
    static MAILBOX_LAST_REWOUND: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(usize::MAX);
    let now = now_millis();
    let epoch = mailbox_epoch(now);
    // Persisted refused backoff in before any fetch
""",
)

# 3. ephemeral_room_app.rs: collapse nested if
sub(
    "crates/aether-app/src/ephemeral_room_app.rs",
    """    if !repair_records.is_empty() {
        if let Some(state_arc) = state.arc_self() {
            let weak = app.as_weak();
""",
    """    if !repair_records.is_empty()
        && let Some(state_arc) = state.arc_self()
    {
            let weak = app.as_weak();
""",
)
sub(
    "crates/aether-app/src/ephemeral_room_app.rs",
    """            });
        }
    }
    let items: Vec<EphemeralRoomItem> = records
""",
    """            });
    }
    let items: Vec<EphemeralRoomItem> = records
""",
)

# 4. first_contact_app.rs: type alias for the membership map
sub(
    "crates/aether-app/src/first_contact_app.rs",
    """#[derive(Default)]
pub(crate) struct FirstContactState {
""",
    """type KnownMemberships = HashMap<String, (String, u64, Vec<(String, String)>)>;

#[derive(Default)]
pub(crate) struct FirstContactState {
""",
)
sub(
    "crates/aether-app/src/first_contact_app.rs",
    """    known_memberships: Mutex<HashMap<String, (String, u64, Vec<(String, String)>)>>,
""",
    """    known_memberships: Mutex<KnownMemberships>,
""",
)

# 5. first_contact_app.rs: collapse nested if
sub(
    "crates/aether-app/src/first_contact_app.rs",
    """            .await
    {
        if note_known_membership(fc, peer_id, &membership) {
            fetch_device_announcements(state, fc, dht, peer_id, &membership, now).await;
        }
    }
    identity_fetch
""",
    """            .await
        && note_known_membership(fc, peer_id, &membership)
    {
        fetch_device_announcements(state, fc, dht, peer_id, &membership, now).await;
    }
    identity_fetch
""",
)

# 6. group_call_app.rs: collapse nested if
sub(
    "crates/aether-app/src/group_call_app.rs",
    """        if let Some((call_id, epoch, secret)) = media_key {
            if !pipeline.arm_sframe(*call_id.as_bytes(), epoch, secret) {
                warn!("SFrame arm refused by pipeline");
            }
        }
""",
    """        if let Some((call_id, epoch, secret)) = media_key
            && !pipeline.arm_sframe(*call_id.as_bytes(), epoch, secret)
        {
            warn!("SFrame arm refused by pipeline");
        }
""",
)

# 7. push.rs: move use item to the top of the function
sub(
    "crates/aether-app/src/push.rs",
    """) -> bool {
    if raw_peer_id.trim().is_empty() {
        return false;
    }
    use aether_messaging::contact::ContactState;
    let entries: Vec<(&str, &aether_messaging::contact::ContactEntry)> =
""",
    """) -> bool {
    use aether_messaging::contact::ContactState;
    if raw_peer_id.trim().is_empty() {
        return false;
    }
    let entries: Vec<(&str, &aether_messaging::contact::ContactEntry)> =
""",
)

# 8. trust_gate_app.rs test: re-deposit strictly inside the cooldown window
sub(
    "crates/aether-app/src/trust_gate_app.rs",
    """        let redeposit_at = declined_at + 60_000;
""",
    """        let redeposit_at = declined_at + DECLINE_COOLDOWN_MILLIS / 2;
""",
)

# 9. app.slint: unblock button touch target 48px high
sub(
    "crates/aether-app/ui/app.slint",
    """                        width: 96px; height: 40px; border-radius: 20px; background: col-raised;
                        Text { text: S.unblock; font-size: 13px * Theme.font-scale; color: col-text; horizontal-alignment: center; vertical-alignment: center; }
""",
    """                        width: 96px; height: 48px; border-radius: 24px; background: col-raised;
                        Text { text: S.unblock; font-size: 13px * Theme.font-scale; color: col-text; horizontal-alignment: center; vertical-alignment: center; }
""",
)

print("all patches applied")
