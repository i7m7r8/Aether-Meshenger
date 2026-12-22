//! Per-device sync watermarks: knowing which sibling still
//! needs which slice of identity state, without waking the
//! ones that are already current.
//!
//! Self-sync fan-out (see `linked_devices`) is fire-and-
//! forget while a sibling is reachable. That leaves two
//! holes. First, a change made while a sibling is offline
//! is simply never delivered to it — nothing records that
//! the sibling is behind, so nothing retries on its next
//! appearance. Second, the only recovery today is resending
//! whole backlogs (call history, drafts, …) to every own
//! device, which wakes mobiles and burns battery/radio for
//! state they already hold.
//!
//! This book closes both with purely local bookkeeping,
//! never transmitted on the wire:
//!
//! - Every identity-level state slice that syncs between
//!   own devices is a [`SyncDomain`] with a local version
//!   counter. Any local change — and any change learned
//!   from a sibling, since that is state a third device may
//!   still lack — calls [`SyncWatermarkBook::bump`].
//! - For each sibling device the book remembers the newest
//!   version of each domain known to have been delivered
//!   to it (its watermark).
//! - [`SyncWatermarkBook::needs_sync`] is then exact: a
//!   device needs a domain iff its watermark is behind the
//!   current version. A device that was never synced needs
//!   every domain that has ever changed; a current device
//!   needs nothing and must not be woken for sync at all
//!   ([`SyncWatermarkBook::pending_devices`]).
//! - Delivery is a two-step snapshot: capture a
//!   [`SyncPlan`] *before* sending, then
//!   [`SyncWatermarkBook::mark_synced`] with that plan only
//!   after the send succeeds. A change that lands while the
//!   send is in flight bumps the version past the plan, so
//!   it is never falsely recorded as delivered.
//!
//! Honest limits: watermarks record what this device
//! believes it delivered, not an acknowledgement from the
//! sibling. A send reported successful by the transport
//! but lost before the sibling persisted it leaves that
//! sibling behind until the domain changes again or a full
//! backlog resend runs (link approval still does one).
//! Versions are local to this device and meaningless to
//! any other; two devices' counters are never compared.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Longest device id this book will track. Matches the
/// bound the signed device list already enforces.
pub const MAX_SYNC_DEVICE_ID_LEN: usize = 128;
/// Most sibling devices tracked at once. Linking itself is
/// unbounded; this only bounds local bookkeeping against a
/// corrupt or hostile persisted book. Devices past the cap
/// are simply treated as never synced (the safe side:
/// they get a full resync, never a skipped one).
pub const MAX_SYNC_TRACKED_DEVICES: usize = 64;

/// One slice of identity-level state that syncs between
/// own linked devices. Each domain versions independently,
/// so a draft change does not force a call-history resend.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SyncDomain {
    /// Contact book (request / accept / decline / block).
    Contacts,
    /// Chat organisation: folders, mutes, archiving, pins.
    ChatOrganization,
    /// Read watermarks and manual-unread flags.
    ReadState,
    /// Composer drafts and the story draft.
    Drafts,
    /// Call-history rows, deletions and clears.
    CallHistory,
    /// Identity-level privacy settings.
    PrivacySettings,
    /// Notification profiles.
    NotificationProfiles,
    /// Saved + recent search history.
    SearchHistory,
    /// The signed device list itself (link / revoke).
    DeviceList,
    // slice5:
    /// Group/channel roster, title, invite state.
    ConversationInfo,
    /// Profile/settings LWW metadata registers.
    Metadata,
    /// Contact deletion tombstones.
    ContactTombstones,
    /// Trust book (verified/blocked/changed, revocations).
    Trust,
}

impl SyncDomain {
    /// Every domain, in declaration order.
    pub const ALL: [Self; 13] = [
        Self::Contacts,
        Self::ChatOrganization,
        Self::ReadState,
        Self::Drafts,
        Self::CallHistory,
        Self::PrivacySettings,
        Self::NotificationProfiles,
        Self::SearchHistory,
        Self::DeviceList,
        // slice5:
        Self::ConversationInfo,
        Self::Metadata,
        Self::ContactTombstones,
        Self::Trust,
    ];

    /// Stable wire/log name (never localised).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contacts => "contacts",
            Self::ChatOrganization => "chat_organization",
            Self::ReadState => "read_state",
            Self::Drafts => "drafts",
            Self::CallHistory => "call_history",
            Self::PrivacySettings => "privacy_settings",
            Self::NotificationProfiles => "notification_profiles",
            Self::SearchHistory => "search_history",
            Self::DeviceList => "device_list",
            // slice5:
            Self::ConversationInfo => "conversation_info",
            Self::Metadata => "metadata",
            Self::ContactTombstones => "contact_tombstones",
            Self::Trust => "trust",
        }
    }

    // slice5: sync trigger discipline.

    /// Trigger class of this domain (see [`SyncClass`]).
    #[must_use]
    pub const fn class(self) -> SyncClass {
        match self {
            // Membership/roster changes: a sibling acting
            // on a stale list can message a revoked device
            // or miss a group, so these push immediately
            // to connected siblings.
            Self::DeviceList
            | Self::Contacts
            | Self::ContactTombstones
            | Self::Trust
            | Self::ConversationInfo => SyncClass::List,
            // Everything else is metadata: it must never
            // wake or dial a sibling by itself. It rides
            // an already-connected sibling after a short
            // debounce, or the next connection's catch-up.
            Self::ChatOrganization
            | Self::ReadState
            | Self::Drafts
            | Self::CallHistory
            | Self::PrivacySettings
            | Self::NotificationProfiles
            | Self::SearchHistory
            | Self::Metadata => SyncClass::Metadata,
        }
    }
}

/// How a sync domain may trigger network activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncClass {
    /// Push immediately to connected siblings; offline
    /// siblings stay watermark-owed for catch-up.
    List,
    /// Never wakes/dials: debounce, then send only to
    /// siblings already connected; the rest catch up on
    /// their next connection.
    Metadata,
}

/// Metadata debounce window: bursts (typing a draft,
/// flipping settings) coalesce into one snapshot send.
pub const METADATA_DEBOUNCE_MILLIS: u64 = 5_000;

/// What the caller should do after a domain changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriggerDecision {
    /// Send now to these connected siblings.
    PushNow(Vec<String>),
    /// Metadata: send at/after this time, and only to
    /// siblings connected then. Do not dial for this.
    DebouncedUntil(u64),
    /// Nobody connected / nothing owed: watermark only.
    WaitForConnection,
}

/// Pure trigger policy, so the discipline is testable
/// without a network: list-class pushes immediately to
/// connected siblings; metadata-class never pushes
/// immediately and never justifies dialling — it becomes
/// due after the debounce and still only rides existing
/// connections (the caller re-checks connectedness then).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncTriggerBook {
    /// domain -> earliest send time (metadata debounce).
    #[serde(default)]
    due_millis: BTreeMap<SyncDomain, u64>,
}

impl SyncTriggerBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A domain changed at `now_millis`;
    /// `connected_siblings` are own devices with a live
    /// session right now (not merely a known address).
    pub fn on_change(
        &mut self,
        domain: SyncDomain,
        now_millis: u64,
        connected_siblings: &[String],
    ) -> TriggerDecision {
        match domain.class() {
            SyncClass::List => {
                if connected_siblings.is_empty() {
                    TriggerDecision::WaitForConnection
                } else {
                    TriggerDecision::PushNow(connected_siblings.to_vec())
                }
            }
            SyncClass::Metadata => {
                // Each change pushes the deadline out, so a
                // burst sends once, after it settles.
                let due = now_millis.saturating_add(METADATA_DEBOUNCE_MILLIS);
                self.due_millis.insert(domain, due);
                TriggerDecision::DebouncedUntil(due)
            }
        }
    }

    /// Metadata domains due at `now_millis`. The caller
    /// sends their snapshots only to connected siblings;
    /// with none connected the domain stays due (it must
    /// not dial), so call [`Self::mark_sent`] only after
    /// an actual send to at least the connected set, and
    /// rely on watermarks for the rest.
    #[must_use]
    pub fn due_domains(&self, now_millis: u64) -> Vec<SyncDomain> {
        self.due_millis
            .iter()
            .filter(|(_, due)| **due <= now_millis)
            .map(|(domain, _)| *domain)
            .collect()
    }

    /// Clear a domain's debounce after sending.
    pub fn mark_sent(&mut self, domain: SyncDomain) {
        self.due_millis.remove(&domain);
    }

    /// Next debounce deadline, for tick scheduling.
    #[must_use]
    pub fn next_due_millis(&self) -> Option<u64> {
        self.due_millis.values().min().copied()
    }
}

/// A delivery snapshot captured before sending: the exact
/// domain versions this send is about to carry to one
/// device. Hand it back to
/// [`SyncWatermarkBook::mark_synced`] only once the send
/// has succeeded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncPlan {
    /// Sibling device the snapshot was captured for.
    pub device_id: String,
    /// Domain versions included in the send. Only domains
    /// the device was behind on are listed.
    pub versions: BTreeMap<SyncDomain, u64>,
}

impl SyncPlan {
    /// True when there is nothing to send: the caller must
    /// not open a sync connection or wake the device.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }
}

/// Local sync-version bookkeeping. Persisted by the app in
/// the encrypted store alongside the linked-device book;
/// never sent to any peer.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncWatermarkBook {
    /// Current local version per domain. Absent = 0 =
    /// never changed on (or learned by) this device.
    #[serde(default)]
    versions: BTreeMap<SyncDomain, u64>,
    /// Newest delivered version per device per domain.
    #[serde(default)]
    delivered: BTreeMap<String, BTreeMap<SyncDomain, u64>>,
}

fn valid_device_id(device_id: &str) -> bool {
    !device_id.is_empty() && device_id.len() <= MAX_SYNC_DEVICE_ID_LEN
}

impl SyncWatermarkBook {
    /// An empty book: nothing changed, nobody synced.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a change to `domain` — local, or learned
    /// from a sibling (a third device may still lack it).
    /// Returns the new version. Saturates instead of
    /// wrapping: a wrapped counter would read as "behind"
    /// forever or, worse, as current.
    pub fn bump(&mut self, domain: SyncDomain) -> u64 {
        let version = self.versions.entry(domain).or_insert(0);
        *version = version.saturating_add(1);
        *version
    }

    /// Current local version of `domain` (0 = unchanged).
    #[must_use]
    pub fn current_version(&self, domain: SyncDomain) -> u64 {
        self.versions.get(&domain).copied().unwrap_or(0)
    }

    /// Newest version of `domain` known delivered to
    /// `device_id` (0 = never, or unknown device).
    #[must_use]
    pub fn delivered_version(&self, device_id: &str, domain: SyncDomain) -> u64 {
        self.delivered
            .get(device_id)
            .and_then(|domains| domains.get(&domain))
            .copied()
            .unwrap_or(0)
    }

    /// Domains `device_id` is behind on, in declaration
    /// order. An unknown device is behind on every domain
    /// that has ever changed; an invalid id is treated the
    /// same way, so a caller bug resyncs rather than skips.
    #[must_use]
    pub fn needs_sync(&self, device_id: &str) -> Vec<SyncDomain> {
        SyncDomain::ALL
            .into_iter()
            .filter(|domain| {
                self.delivered_version(device_id, *domain) < self.current_version(*domain)
            })
            .collect()
    }

    /// True when `device_id` holds every changed domain:
    /// it must not be woken or reconnected for sync.
    #[must_use]
    pub fn is_up_to_date(&self, device_id: &str) -> bool {
        self.needs_sync(device_id).is_empty()
    }

    /// Of `known_device_ids` (typically the signed list's
    /// siblings), those that are behind on at least one
    /// domain — the exact wake/reconnect list. Input order
    /// is preserved and duplicates collapse.
    #[must_use]
    pub fn pending_devices<'a>(
        &self,
        known_device_ids: impl IntoIterator<Item = &'a str>,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        known_device_ids
            .into_iter()
            .filter(|id| seen.insert(*id) && !self.is_up_to_date(id))
            .map(str::to_owned)
            .collect()
    }

    /// Capture what a send to `device_id` must carry,
    /// before sending. Domains already current are left
    /// out, so an up-to-date device yields an empty plan.
    #[must_use]
    pub fn plan(&self, device_id: &str) -> SyncPlan {
        SyncPlan {
            device_id: device_id.to_owned(),
            versions: self
                .needs_sync(device_id)
                .into_iter()
                .map(|domain| (domain, self.current_version(domain)))
                .collect(),
        }
    }

    /// Record a successful send of `plan`. Watermarks only
    /// move forward, and never past the current version,
    /// so a stale or replayed plan cannot hide a later
    /// change. Returns false when the plan's device id is
    /// invalid or the tracking cap is already reached by
    /// other devices; the device then stays "never synced"
    /// and will be offered a full resync next time.
    pub fn mark_synced(&mut self, plan: &SyncPlan) -> bool {
        if !valid_device_id(&plan.device_id) {
            return false;
        }
        if !self.delivered.contains_key(&plan.device_id)
            && self.delivered.len() >= MAX_SYNC_TRACKED_DEVICES
        {
            return false;
        }
        let clamped: Vec<(SyncDomain, u64)> = plan
            .versions
            .iter()
            .map(|(domain, version)| (*domain, (*version).min(self.current_version(*domain))))
            .collect();
        let entry = self.delivered.entry(plan.device_id.clone()).or_default();
        for (domain, version) in clamped {
            let watermark = entry.entry(domain).or_insert(0);
            *watermark = (*watermark).max(version);
        }
        true
    }

    /// Forget one device (revoked or unlinked). If it ever
    /// re-links it starts as never synced and receives a
    /// full resync. Returns whether it was tracked.
    pub fn forget_device(&mut self, device_id: &str) -> bool {
        self.delivered.remove(device_id).is_some()
    }

    /// Drop watermarks for every device not in
    /// `keep_device_ids` — call with the signed list's
    /// current siblings after a link/revoke so revoked
    /// devices cannot accumulate or be woken. Returns how
    /// many were dropped.
    pub fn retain_devices<'a>(
        &mut self,
        keep_device_ids: impl IntoIterator<Item = &'a str>,
    ) -> usize {
        let keep: BTreeSet<&str> = keep_device_ids.into_iter().collect();
        let before = self.delivered.len();
        self.delivered.retain(|id, _| keep.contains(id.as_str()));
        before - self.delivered.len()
    }

    /// Repair a book loaded from disk: drop invalid device
    /// ids, clamp watermarks that claim delivery of a
    /// version this device never reached (corrupt or
    /// restored-from-elsewhere state must resync, not
    /// skip), and enforce the tracking cap deterministically
    /// (lowest device ids kept). Idempotent.
    pub fn sanitise(&mut self) {
        let versions = self.versions.clone();
        self.delivered.retain(|id, domains| {
            if !valid_device_id(id) {
                return false;
            }
            domains.retain(|domain, watermark| {
                *watermark = (*watermark).min(versions.get(domain).copied().unwrap_or(0));
                *watermark > 0
            });
            true
        });
        while self.delivered.len() > MAX_SYNC_TRACKED_DEVICES {
            let Some(last) = self.delivered.keys().next_back().cloned() else {
                break;
            };
            self.delivered.remove(&last);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_device_needs_every_changed_domain_only() {
        let mut book = SyncWatermarkBook::new();
        assert!(book.is_up_to_date("tablet"));
        book.bump(SyncDomain::Contacts);
        book.bump(SyncDomain::Drafts);
        assert_eq!(
            book.needs_sync("tablet"),
            vec![SyncDomain::Contacts, SyncDomain::Drafts]
        );
        assert_eq!(book.pending_devices(["tablet"]), vec!["tablet"]);
    }

    #[test]
    fn plan_then_mark_makes_device_current_without_waking_it() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::Contacts);
        let plan = book.plan("tablet");
        assert!(!plan.is_empty());
        assert!(book.mark_synced(&plan));
        assert!(book.is_up_to_date("tablet"));
        assert!(book.plan("tablet").is_empty());
        assert_eq!(
            book.pending_devices(["tablet", "tablet"]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn change_during_send_is_not_marked_delivered() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::CallHistory);
        let plan = book.plan("phone");
        // A second change lands while the send is in flight.
        book.bump(SyncDomain::CallHistory);
        assert!(book.mark_synced(&plan));
        assert_eq!(book.needs_sync("phone"), vec![SyncDomain::CallHistory]);
        assert_eq!(book.delivered_version("phone", SyncDomain::CallHistory), 1);
    }

    #[test]
    fn watermarks_never_regress_or_claim_the_future() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::ReadState);
        book.bump(SyncDomain::ReadState);
        let future = SyncPlan {
            device_id: "tablet".to_owned(),
            versions: BTreeMap::from([(SyncDomain::ReadState, u64::MAX)]),
        };
        assert!(book.mark_synced(&future));
        assert_eq!(book.delivered_version("tablet", SyncDomain::ReadState), 2);
        let stale = SyncPlan {
            device_id: "tablet".to_owned(),
            versions: BTreeMap::from([(SyncDomain::ReadState, 1)]),
        };
        assert!(book.mark_synced(&stale));
        assert_eq!(book.delivered_version("tablet", SyncDomain::ReadState), 2);
    }

    #[test]
    fn domains_version_independently() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::Drafts);
        let plan = book.plan("tablet");
        assert!(book.mark_synced(&plan));
        book.bump(SyncDomain::PrivacySettings);
        assert_eq!(book.needs_sync("tablet"), vec![SyncDomain::PrivacySettings]);
    }

    #[test]
    fn revoked_devices_are_forgotten_and_resync_if_relinked() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::Contacts);
        for id in ["tablet", "desktop", "old-phone"] {
            let plan = book.plan(id);
            assert!(book.mark_synced(&plan));
        }
        assert_eq!(book.retain_devices(["tablet", "desktop"]), 1);
        assert_eq!(book.needs_sync("old-phone"), vec![SyncDomain::Contacts]);
        assert!(book.forget_device("tablet"));
        assert!(!book.forget_device("tablet"));
        assert!(book.is_up_to_date("desktop"));
    }

    #[test]
    fn tracking_cap_refuses_new_devices_but_not_known_ones() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::DeviceList);
        for i in 0..MAX_SYNC_TRACKED_DEVICES {
            let plan = book.plan(&format!("device-{i}"));
            assert!(book.mark_synced(&plan));
        }
        let overflow = book.plan("one-too-many");
        assert!(!book.mark_synced(&overflow));
        // Refused means never synced: still offered resync.
        assert_eq!(
            book.needs_sync("one-too-many"),
            vec![SyncDomain::DeviceList]
        );
        book.bump(SyncDomain::DeviceList);
        let known = book.plan("device-0");
        assert!(book.mark_synced(&known));
        assert!(book.is_up_to_date("device-0"));
    }

    #[test]
    fn invalid_ids_are_never_tracked() {
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::Contacts);
        for id in ["", &"x".repeat(MAX_SYNC_DEVICE_ID_LEN + 1)] {
            let plan = book.plan(id);
            assert!(!book.mark_synced(&plan));
            assert_eq!(book.needs_sync(id), vec![SyncDomain::Contacts]);
        }
    }

    #[test]
    fn sanitise_repairs_corrupt_persisted_book() {
        let mut book: SyncWatermarkBook = serde_json::from_value(serde_json::json!({
            "versions": {"contacts": 2},
            "delivered": {
                "": {"contacts": 2},
                "tablet": {"contacts": 99, "drafts": 5},
                "desktop": {"contacts": 1}
            }
        }))
        .expect("fixture parses");
        book.sanitise();
        // Future watermark clamped to current; unchanged
        // domain dropped; empty id dropped.
        assert!(book.is_up_to_date("tablet"));
        assert_eq!(book.delivered_version("tablet", SyncDomain::Drafts), 0);
        assert_eq!(book.needs_sync("desktop"), vec![SyncDomain::Contacts]);
        let once = book.clone();
        book.sanitise();
        assert_eq!(book, once);
    }

    #[test]
    fn serde_round_trip_and_domain_names_are_stable() {
        let mut book = SyncWatermarkBook::new();
        for domain in SyncDomain::ALL {
            book.bump(domain);
            assert_ne!(domain.as_str(), "");
        }
        let plan = book.plan("tablet");
        assert_eq!(plan.versions.len(), SyncDomain::ALL.len());
        assert!(book.mark_synced(&plan));
        let json = serde_json::to_string(&book).expect("serialises");
        let back: SyncWatermarkBook = serde_json::from_str(&json).expect("parses");
        assert_eq!(back, book);
        assert!(back.is_up_to_date("tablet"));
    }

    // slice5: trigger discipline.
    #[test]
    fn list_class_pushes_now_metadata_never_wakes() {
        let mut triggers = SyncTriggerBook::new();
        let connected = vec!["tablet".to_string()];
        assert_eq!(
            triggers.on_change(SyncDomain::DeviceList, 1_000, &connected),
            TriggerDecision::PushNow(connected.clone())
        );
        assert_eq!(
            triggers.on_change(SyncDomain::Contacts, 1_000, &[]),
            TriggerDecision::WaitForConnection
        );
        // Metadata: debounced even with a connected sibling,
        // and a burst extends the deadline (one send).
        assert_eq!(
            triggers.on_change(SyncDomain::Metadata, 1_000, &connected),
            TriggerDecision::DebouncedUntil(1_000 + METADATA_DEBOUNCE_MILLIS)
        );
        assert_eq!(
            triggers.on_change(SyncDomain::Metadata, 3_000, &connected),
            TriggerDecision::DebouncedUntil(3_000 + METADATA_DEBOUNCE_MILLIS)
        );
        assert_eq!(
            triggers.due_domains(7_999),
            [] as [crate::sync_watermark::SyncDomain; 0]
        );
        assert_eq!(triggers.due_domains(8_000), vec![SyncDomain::Metadata]);
        triggers.mark_sent(SyncDomain::Metadata);
        assert_eq!(
            triggers.due_domains(u64::MAX),
            [] as [crate::sync_watermark::SyncDomain; 0]
        );
        for domain in SyncDomain::ALL {
            let _ = domain.class();
        }
        assert_eq!(SyncDomain::ConversationInfo.class(), SyncClass::List);
        assert_eq!(SyncDomain::ReadState.class(), SyncClass::Metadata);
    }

    // slice5 completion: Trust is a list-class domain in
    // bundle/catch-up accounting — a sibling behind on
    // trust is owed exactly that snapshot, and marking it
    // synced does not clear other owed domains.
    #[test]
    fn slice5_trust_domain_list_class_and_catchup_owed() {
        assert!(SyncDomain::ALL.contains(&SyncDomain::Trust));
        assert_eq!(SyncDomain::Trust.class(), SyncClass::List);
        assert_eq!(SyncDomain::Trust.as_str(), "trust");
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::Trust);
        book.bump(SyncDomain::Contacts);
        assert_eq!(
            book.needs_sync("tablet"),
            vec![SyncDomain::Contacts, SyncDomain::Trust]
        );
        assert_eq!(book.pending_devices(["tablet"]), vec!["tablet"]);
        let mut plan = book.plan("tablet");
        plan.versions.retain(|d, _| *d == SyncDomain::Trust);
        assert!(book.mark_synced(&plan));
        assert_eq!(book.needs_sync("tablet"), vec![SyncDomain::Contacts]);
        // A later trust change re-owes trust (catch-up), and
        // a current sibling is not woken for it.
        let plan = book.plan("tablet");
        assert!(book.mark_synced(&plan));
        assert!(book.is_up_to_date("tablet"));
        book.bump(SyncDomain::Trust);
        assert_eq!(book.needs_sync("tablet"), vec![SyncDomain::Trust]);
        assert!(book.needs_sync("desktop").contains(&SyncDomain::Trust));
    }

    #[test]
    fn scoped_plan_mark_does_not_clear_other_owed_domains() {
        // slice5 regression: broadcast/learned/send paths
        // mark only the domain actually sent.
        let mut book = SyncWatermarkBook::new();
        book.bump(SyncDomain::DeviceList);
        book.bump(SyncDomain::Contacts);
        book.bump(SyncDomain::Trust);
        let mut plan = book.plan("tablet");
        plan.versions.retain(|d, _| *d == SyncDomain::DeviceList);
        assert!(book.mark_synced(&plan));
        assert_eq!(
            book.needs_sync("tablet"),
            vec![SyncDomain::Contacts, SyncDomain::Trust]
        );
    }
}
