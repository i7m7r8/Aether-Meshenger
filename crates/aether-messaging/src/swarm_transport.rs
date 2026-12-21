//! Swarm routing + DAG anti-entropy transport state machine.
//! Clean-room original pure Rust: signed expiring mobile leases,
//! gossip partition heal, heads offer/page sync. No sockets;
//! app executes returned actions over existing encrypted frames.
use crate::conversation_dag::{Commit, ConversationDag, MergeReport, SyncOffer, SyncPage};
use aether_crypto::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use aether_p2p::{MaintainPlan, MemberId, SwarmGossip, SwarmMaintainer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LEASE_MAX_MILLIS: u64 = 24 * 60 * 60 * 1000;
pub const PAGE_LIMIT: usize = 64;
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
    pub fn sign(
        issuer: String,
        device: MemberId,
        issued: u64,
        expires: u64,
        key: &HybridSigningKeypair,
    ) -> Self {
        let mut l = Self {
            issuer,
            device,
            issued_millis: issued,
            expires_millis: expires,
            signature: String::new(),
        };
        l.signature = hex(&key.sign(&l.bytes()).to_bytes());
        l
    }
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
    b.iter().map(|x| format!("{x:02x}")).collect()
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
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwarmAction {
    Send(MemberId, SwarmFrame),
    Dial(MemberId),
    Drop(MemberId),
    NotifyMobile(MemberId),
    Merged(MergeReport),
}
pub struct SwarmNode {
    pub maintainer: SwarmMaintainer,
    pub dag: ConversationDag,
    leases: BTreeMap<MemberId, MobileLease>,
}
impl SwarmNode {
    pub fn new(me: MemberId, dag: ConversationDag) -> Self {
        Self {
            maintainer: SwarmMaintainer::new(me),
            dag,
            leases: BTreeMap::new(),
        }
    }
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
        a.extend(p.notify_mobile.into_iter().map(SwarmAction::NotifyMobile));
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
                let page = self.dag.missing_for(&heads, PAGE_LIMIT);
                vec![SwarmAction::Send(peer, SwarmFrame::Page { page })]
            }
            SwarmFrame::Page { page } => {
                let report = self.dag.merge_page(&page.commits, resolve);
                let mut a = vec![SwarmAction::Merged(report)];
                if !page.complete {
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
                found => {
                    let _ = self.maintainer.merge_found(&found, now);
                    self.maintain(now, false)
                }
            },
            SwarmFrame::Lease(l) => {
                self.accept_lease(l, now, resolve);
                vec![]
            }
        }
    }
    fn offer_actions(&self, peer: MemberId, offer: &SyncOffer) -> Vec<SwarmAction> {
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
    pub fn append_local(
        &mut self,
        commit: Commit,
        resolve: &dyn Fn(&str) -> Option<HybridVerifyingKey>,
    ) -> Result<Vec<SwarmAction>, crate::conversation_dag::DagError> {
        self.dag.insert(commit, resolve)?;
        Ok(self
            .maintainer
            .connected()
            .into_iter()
            .map(|p| {
                SwarmAction::Send(
                    p,
                    SwarmFrame::Offer {
                        offer: self.dag.offer(),
                    },
                )
            })
            .collect())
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
        assert!(n.maintainer.mobile_members().is_empty());
        let mut bad = l;
        bad.expires_millis = 20_000;
        assert!(!n.accept_lease(bad, 100, &r));
    }
}
