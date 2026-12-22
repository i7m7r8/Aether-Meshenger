//! Swarm routing + DAG anti-entropy transport state machine.
//! Clean-room original pure Rust: signed expiring mobile leases,
//! gossip partition heal, heads offer/page sync. No sockets;
//! app executes returned actions over existing encrypted frames.
use crate::conversation_dag::{Commit, ConversationDag, MergeReport, SyncOffer, SyncPage};
use aether_crypto::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_p2p::{MaintainPlan, MemberId, SwarmGossip, SwarmMaintainer, closest_members};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LEASE_MAX_MILLIS: u64 = 24 * 60 * 60 * 1000;
pub const PAGE_LIMIT: usize = 64;
// slice3 sync budgets / cadences: flow control against a peer
// flooding pages or draining history in a loop, not product caps
// (the window refills; honest sync of any size completes).
/// Commits one peer may send us per budget window.
pub const SYNC_BUDGET_COMMITS: usize = 2_048;
/// Commits we will serve one peer per budget window.
pub const SYNC_BUDGET_SERVE: usize = 2_048;
/// Budget window length.
pub const SYNC_BUDGET_WINDOW_MILLIS: u64 = 60_000;
/// Renew our mobile lease when it has less than this left.
pub const LEASE_RENEW_BEFORE_MILLIS: u64 = 60 * 60 * 1000;
/// FIND gossip refresh cadence while connected.
pub const FIND_REFRESH_MILLIS: u64 = 5 * 60 * 1000;
/// Connected peers a wake request is fanned to (closest two).
pub const WAKE_FANOUT: usize = 2;
const DOMAIN: &[u8] = b"aether swarm mobile lease v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileLease {
    pub issuer: String,
    pub device: MemberId,
    pub issued_millis: u64,
    pub expires_millis: u64,
    pub signature: String,
}
impl MobileLease {
    fn bytes(&self) -> Vec<u8> {
        let mut o = DOMAIN.to_vec();
        o.extend(self.issuer.as_bytes());
        o.push(0);
        o.extend(self.device);
        o.extend(self.issued_millis.to_be_bytes());
        o.extend(self.expires_millis.to_be_bytes());
        o
    }
    /// Sign a fresh lease for `device`.
    #[must_use]
    pub fn sign(
        issuer: String,
        device: MemberId,
        issued_millis: u64,
        expires_millis: u64,
        key: &HybridSigningKeypair,
    ) -> Self {
        let mut l = Self {
            issuer,
            device,
            issued_millis,
            expires_millis,
            signature: String::new(),
        };
        l.signature = hex(&key.sign(&l.bytes()).to_bytes());
        l
    }
    /// slice3: sign via closure (app `Identity::sign`).
    #[must_use]
    pub fn sign_by(
        issuer: String,
        device: MemberId,
        issued_millis: u64,
        expires_millis: u64,
        sign: &dyn Fn(&[u8]) -> HybridSignature,
    ) -> Self {
        let mut l = Self {
            issuer,
            device,
            issued_millis,
            expires_millis,
            signature: String::new(),
        };
        l.signature = hex(&sign(&l.bytes()).to_bytes());
        l
    }
    /// Whether the lease is live at `now` and its signature
    /// verifies under `key`.
    #[must_use]
    pub fn verify(&self, now: u64, key: &HybridVerifyingKey) -> bool {
        if self.expires_millis <= now
            || self.expires_millis <= self.issued_millis
            || self.expires_millis - self.issued_millis > LEASE_MAX_MILLIS
            || self.issued_millis > now.saturating_add(300_000)
        {
            return false;
        }
        let Some(sig) = unhex(&self.signature).and_then(|b| HybridSignature::from_bytes(&b).ok())
        else {
            return false;
        };
        HybridSigningKeypair::verify(key, &self.bytes(), &sig).is_ok()
    }
    fn newer(&self, o: &Self) -> bool {
        (self.expires_millis, self.issued_millis) > (o.expires_millis, o.issued_millis)
    }
}
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(b.len() * 2);
    for byte in b {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "swarm_frame", rename_all = "snake_case")]
pub enum SwarmFrame {
    Hello {
        offer: SyncOffer,
        lease: Option<MobileLease>,
    },
    Offer {
        offer: SyncOffer,
    },
    Request {
        heads: Vec<String>,
    },
    Page {
        page: SyncPage,
    },
    Gossip(SwarmGossip),
    Lease(MobileLease),
    /// slice3: ask a connected peer to wake `device` (the
    /// closest connected members relay the wake; the device
    /// itself is mobile/leased and not directly dialled).
    Wake {
        device: MemberId,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwarmAction {
    Send(MemberId, SwarmFrame),
    Dial(MemberId),
    Drop(MemberId),
    NotifyMobile(MemberId),
    Merged(MergeReport),
    /// slice3: our mobile lease is expiring; the app signs a
    /// fresh one and calls `set_own_lease` (which broadcasts).
    RenewLease,
    /// slice3: DAG changed; the app persists new commits+meta.
    Persist,
}

/// slice3: per-peer sync budget window.
#[derive(Clone, Copy, Debug, Default)]
struct PeerBudget {
    window_start: u64,
    received: usize,
    served: usize,
}

impl PeerBudget {
    fn roll(&mut self, now: u64) {
        if now.saturating_sub(self.window_start) >= SYNC_BUDGET_WINDOW_MILLIS {
            self.window_start = now;
            self.received = 0;
            self.served = 0;
        }
    }
}
pub struct SwarmNode {
    pub maintainer: SwarmMaintainer,
    pub dag: ConversationDag,
    leases: BTreeMap<MemberId, MobileLease>,
    /// slice3: per-peer sync budgets.
    budgets: BTreeMap<MemberId, PeerBudget>,
    /// slice3: our own lease expiry (0 = none issued).
    own_lease_expiry: u64,
    /// slice3: last FIND refresh sent.
    last_find_millis: u64,
    /// slice3: clone progress — commits the source advertised
    /// vs held, for UI. `None` once caught up / unknown.
    pub clone_total: Option<usize>,
    /// slice3 P0-4: caller-verified checkpoint signers (group
    /// owner/admins from outside any snapshot). Empty = a
    /// checkpoint page can never seed an empty DAG.
    pub trusted_checkpoint_signers: std::collections::BTreeSet<String>,
}
impl SwarmNode {
    /// A swarm node for `me` over `dag`.
    #[must_use]
    pub fn new(me: MemberId, dag: ConversationDag) -> Self {
        Self {
            maintainer: SwarmMaintainer::new(me),
            dag,
            leases: BTreeMap::new(),
            budgets: BTreeMap::new(),
            own_lease_expiry: 0,
            last_find_millis: 0,
            clone_total: None,
            trusted_checkpoint_signers: std::collections::BTreeSet::new(),
        }
    }
    /// slice3: install our freshly signed lease and broadcast
    /// it to connected peers.
    pub fn set_own_lease(&mut self, lease: MobileLease) -> Vec<SwarmAction> {
        self.own_lease_expiry = lease.expires_millis;
        let mut peers = self.maintainer.connected();
        let Some(last) = peers.pop() else {
            return Vec::new();
        };
        let mut actions: Vec<SwarmAction> = peers
            .into_iter()
            .map(|peer| SwarmAction::Send(peer, SwarmFrame::Lease(lease.clone())))
            .collect();
        actions.push(SwarmAction::Send(last, SwarmFrame::Lease(lease)));
        actions
    }
    /// slice3: clone/sync progress `(held, advertised_total)`.
    #[must_use]
    pub fn sync_progress(&self) -> (usize, Option<usize>) {
        (self.dag.len(), self.clone_total)
    }
    fn budget(&mut self, peer: MemberId, now: u64) -> &mut PeerBudget {
        let budget = self.budgets.entry(peer).or_default();
        budget.roll(now);
        budget
    }
    /// The hello frame advertising our offer and `lease`.
    #[must_use]
    pub fn hello(&self, lease: Option<MobileLease>) -> SwarmFrame {
        SwarmFrame::Hello {
            offer: self.dag.offer(),
            lease,
        }
    }
    /// Accept only issuer-resolved signed lease; forged/expired never suppresses dial.
    pub fn accept_lease(
        &mut self,
        lease: MobileLease,
        now: u64,
        resolve: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> bool {
        let Some(key) = resolve(&lease.issuer) else {
            return false;
        };
        if !lease.verify(now, &key) {
            return false;
        }
        if self
            .leases
            .get(&lease.device)
            .is_some_and(|old| !lease.newer(old))
        {
            return false;
        }
        self.maintainer.learn(lease.device, true, now);
        self.leases.insert(lease.device, lease);
        true
    }
    pub fn expire_leases(&mut self, now: u64) {
        let dead: Vec<_> = self
            .leases
            .iter()
            .filter(|(_, l)| l.expires_millis <= now)
            .map(|(d, _)| *d)
            .collect();
        for d in dead {
            self.leases.remove(&d);
            self.maintainer.learn(d, false, now);
        }
    }
    pub fn maintain(&mut self, now: u64, pending: bool) -> Vec<SwarmAction> {
        self.expire_leases(now);
        let p: MaintainPlan = self.maintainer.maintain(now, pending);
        let mut a: Vec<_> = p.dial.into_iter().map(SwarmAction::Dial).collect();
        a.extend(p.drop.into_iter().map(SwarmAction::Drop));
        // slice3 wake: notify the mobile member via the two
        // connected peers closest to it (they are likeliest to
        // reach it), plus the app-level NotifyMobile action.
        let connected = self.maintainer.connected();
        for device in p.notify_mobile {
            a.push(SwarmAction::NotifyMobile(device));
            for relay in closest_members(&device, &connected)
                .into_iter()
                .take(WAKE_FANOUT)
            {
                a.push(SwarmAction::Send(relay, SwarmFrame::Wake { device }));
            }
        }
        // slice3 lease renewal: ask the app to re-sign before
        // expiry so peers keep honouring our mobile lease.
        if self.own_lease_expiry > 0
            && self.own_lease_expiry.saturating_sub(now) <= LEASE_RENEW_BEFORE_MILLIS
        {
            a.push(SwarmAction::RenewLease);
        }
        // slice3 FIND refresh: periodically re-discover members
        // through connected peers (partition heal), bounded.
        if !connected.is_empty() && now.saturating_sub(self.last_find_millis) >= FIND_REFRESH_MILLIS
        {
            self.last_find_millis = now;
            for peer in connected.into_iter().take(4) {
                a.push(SwarmAction::Send(
                    peer,
                    SwarmFrame::Gossip(SwarmGossip::Find {
                        target: self.maintainer.me(),
                        count: 128,
                    }),
                ));
            }
        }
        a
    }
    pub fn on_connect(&mut self, peer: MemberId, now: u64) -> Vec<SwarmAction> {
        self.maintainer.mark_connected(peer, now);
        vec![
            SwarmAction::Send(peer, self.hello(None)),
            SwarmAction::Send(
                peer,
                SwarmFrame::Gossip(SwarmGossip::Find {
                    target: self.maintainer.me(),
                    count: 128,
                }),
            ),
        ]
    }
    pub fn handle(
        &mut self,
        peer: MemberId,
        frame: SwarmFrame,
        now: u64,
        resolve: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> Vec<SwarmAction> {
        match frame {
            SwarmFrame::Hello { offer, lease } => {
                let mut a = vec![];
                if let Some(l) = lease {
                    self.accept_lease(l, now, resolve);
                }
                a.extend(self.offer_actions(peer, &offer));
                a
            }
            SwarmFrame::Offer { offer } => self.offer_actions(peer, &offer),
            SwarmFrame::Request { heads } => {
                // slice3 serve budget per peer/window.
                let budget = self.budget(peer, now);
                let remaining = SYNC_BUDGET_SERVE.saturating_sub(budget.served);
                if remaining == 0 {
                    return Vec::new();
                }
                let page = self.dag.missing_for(&heads, PAGE_LIMIT.min(remaining));
                self.budget(peer, now).served += page.commits.len();
                vec![SwarmAction::Send(peer, SwarmFrame::Page { page })]
            }
            SwarmFrame::Page { page } => {
                // slice3 receive budget: an over-budget page is
                // dropped whole (never partially merged), and we
                // stop requesting until the window rolls.
                let budget = self.budget(peer, now);
                if budget.received + page.commits.len() > SYNC_BUDGET_COMMITS {
                    return vec![SwarmAction::Merged(MergeReport::default())];
                }
                self.budget(peer, now).received += page.commits.len();
                let report = self.dag.merge_page_with_trust(
                    &page.commits,
                    resolve,
                    &self.trusted_checkpoint_signers.clone(),
                );
                let inserted = report.inserted;
                let mut a = vec![SwarmAction::Merged(report)];
                if inserted > 0 {
                    a.push(SwarmAction::Persist);
                }
                if page.complete {
                    self.clone_total = None;
                } else {
                    a.push(SwarmAction::Send(
                        peer,
                        SwarmFrame::Request {
                            heads: self.dag.heads(),
                        },
                    ));
                }
                a
            }
            SwarmFrame::Gossip(g) => match g {
                SwarmGossip::Find { target, count } => vec![SwarmAction::Send(
                    peer,
                    SwarmFrame::Gossip(self.maintainer.answer_find(&target, usize::from(count))),
                )],
                found @ SwarmGossip::Found { .. } => {
                    let _ = self.maintainer.merge_found(&found, now);
                    self.maintain(now, false)
                }
            },
            SwarmFrame::Lease(l) => {
                self.accept_lease(l, now, resolve);
                vec![]
            }
            // slice3: a wake for a device we may reach — surface
            // as NotifyMobile; the app dials/notifies if it is a
            // known member, ignores otherwise.
            SwarmFrame::Wake { device } => vec![SwarmAction::NotifyMobile(device)],
        }
    }
    fn offer_actions(&mut self, peer: MemberId, offer: &SyncOffer) -> Vec<SwarmAction> {
        // slice3 clone progress for UI.
        if offer.commit_count > self.dag.len() {
            self.clone_total = Some(offer.commit_count);
        }
        let mut a = vec![];
        // Partition heal both ways: send what peer lacks, request what we lack.
        let page = self.dag.missing_for(&offer.heads, PAGE_LIMIT);
        if !page.commits.is_empty() {
            a.push(SwarmAction::Send(peer, SwarmFrame::Page { page }));
        }
        if !self.dag.unknown_heads(&offer.heads).is_empty()
            || (self.dag.is_empty() && offer.commit_count > 0)
        {
            a.push(SwarmAction::Send(
                peer,
                SwarmFrame::Request {
                    heads: self.dag.heads(),
                },
            ));
        }
        a
    }
    /// Append a locally authored commit and broadcast the
    /// new offer to connected peers.
    ///
    /// # Errors
    ///
    /// Returns the DAG error if `commit` does not insert.
    pub fn append_local(
        &mut self,
        commit: Commit,
        resolve: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> Result<Vec<SwarmAction>, crate::conversation_dag::DagError> {
        self.dag.insert(commit, resolve)?;
        let mut actions = vec![SwarmAction::Persist];
        actions.extend(self.maintainer.connected().into_iter().map(|p| {
            SwarmAction::Send(
                p,
                SwarmFrame::Offer {
                    offer: self.dag.offer(),
                },
            )
        }));
        Ok(actions)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forged_lease_rejected_signed_expires() {
        let k = HybridSigningKeypair::generate();
        let me = [1; 32];
        let dev = [2; 32];
        let mut n = SwarmNode::new(me, ConversationDag::new());
        let l = MobileLease::sign("alice".into(), dev, 0, 10_000, &k);
        let r = |_: &str| Some(k.verifying_key());
        assert!(n.accept_lease(l.clone(), 100, &r));
        assert_eq!(n.maintainer.mobile_members(), vec![dev]);
        n.expire_leases(10_001);
        assert_eq!(n.maintainer.mobile_members(), [] as [[u8; 32]; 0]);
        let mut bad = l;
        bad.expires_millis = 20_000;
        assert!(!n.accept_lease(bad, 100, &r));
    }
    #[test]
    fn lease_renewal_wake_and_find_refresh_actions() {
        // slice3: maintain emits RenewLease near expiry, FIND
        // refresh to connected peers, wake via closest relays.
        let k = HybridSigningKeypair::generate();
        let me = [1u8; 32];
        let mut n = SwarmNode::new(me, ConversationDag::new());
        let peer = [9u8; 32];
        n.maintainer.learn(peer, false, 0);
        n.maintainer.mark_connected(peer, 0);
        let lease = MobileLease::sign_by("me".into(), me, 0, 3_600_000, &|b| k.sign(b));
        let actions = n.set_own_lease(lease);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, SwarmAction::Send(_, SwarmFrame::Lease(_))))
        );
        // 30 min before expiry: renewal due + FIND refresh due.
        let actions = n.maintain(1_800_000, false);
        assert!(actions.contains(&SwarmAction::RenewLease), "{actions:?}");
        assert!(actions.iter().any(|a| matches!(
            a,
            SwarmAction::Send(_, SwarmFrame::Gossip(SwarmGossip::Find { .. }))
        )));
        // Wake frame surfaces as NotifyMobile.
        let device = [7u8; 32];
        let actions = n.handle(peer, SwarmFrame::Wake { device }, 1_800_000, &|_| None);
        assert_eq!(actions, vec![SwarmAction::NotifyMobile(device)]);
    }

    #[test]
    fn sync_budget_drops_over_budget_page() {
        // slice3: per-peer receive budget.
        let me = [1u8; 32];
        let peer = [9u8; 32];
        let mut n = SwarmNode::new(me, ConversationDag::new());
        n.budgets.insert(
            peer,
            PeerBudget {
                window_start: 0,
                received: SYNC_BUDGET_COMMITS,
                served: 0,
            },
        );
        let page = crate::conversation_dag::SyncPage {
            commits: Vec::new(),
            complete: false,
        };
        // Empty page within budget still merges (no-op).
        let actions = n.handle(peer, SwarmFrame::Page { page }, 1_000, &|_| None);
        assert!(matches!(actions[0], SwarmAction::Merged(_)));
        // Serve budget exhausted: request answered with nothing.
        n.budgets.insert(
            peer,
            PeerBudget {
                window_start: 0,
                received: 0,
                served: SYNC_BUDGET_SERVE,
            },
        );
        let actions = n.handle(
            peer,
            SwarmFrame::Request { heads: Vec::new() },
            1_000,
            &|_| None,
        );
        assert_eq!(actions, [] as [crate::swarm_transport::SwarmAction; 0]);
        // Window roll refills.
        let actions = n.handle(
            peer,
            SwarmFrame::Request { heads: Vec::new() },
            SYNC_BUDGET_WINDOW_MILLIS + 1,
            &|_| None,
        );
        assert_eq!(actions.len(), 1);
    }
}
