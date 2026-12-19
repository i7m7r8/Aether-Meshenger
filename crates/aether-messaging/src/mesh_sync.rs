//! Encounter sync protocol for the store-and-forward mesh
//! ([`crate::store_forward`]).
//!
//! The custody engine defines envelopes, quotas and receipts;
//! this module defines what two peers actually say when they
//! meet (LAN discovery, a direct connection, any transport
//! that can carry opaque frames):
//!
//! 1. Either side sends [`MeshFrame::Hello`] with its current
//!    delivery tags (see `delivery_tags_for`). The carrier
//!    answers [`MeshFrame::Deliver`] with envelopes claimable
//!    by those tags — the recipient is present, custody ends.
//! 2. A depositor sends [`MeshFrame::Deposit`] with one sealed
//!    envelope. The carrier answers [`MeshFrame::Receipt`]
//!    (signed custody receipt) or [`MeshFrame::Refused`] with a
//!    coarse reason; quota details are never leaked.
//! 3. A carrier re-offering custody sends [`MeshFrame::Offer`]
//!    (envelope ids only). The peer answers
//!    [`MeshFrame::Want`] with the ids it does not already
//!    know, and the carrier deposits those (hop consumed).
//!
//! Bounds: at most [`MAX_TAGS_PER_HELLO`] tags, [`MAX_OFFER_IDS`]
//! ids and [`MAX_DELIVER_PER_FRAME`] envelopes per frame; every
//! frame is strict-decoded (exact lengths, known kind) and the
//! custody store enforces its own quotas on deposit. The
//! depositor peer id passed to [`MeshSync::handle`] must be the
//! authenticated transport identity — see the Sybil note in
//! `store_forward`.
//!
//! Privacy, plainly: `Hello` tags are the same rotating tags
//! carriers already see on envelopes; presenting them reveals
//! "envelopes for this tag are mine" to the peer in front of
//! you, which is the point of claiming. Nothing here reveals
//! sender, recipient identity, or payload.

use aether_crypto::Identity;

use crate::store_forward::{
    CustodyReceipt, CustodyStore, DeliveryTag, EnvelopeId, SealedEnvelope, StoreForwardError,
};

/// Magic prefix of every mesh-sync frame.
pub const MESH_SYNC_MAGIC: &[u8; 6] = b"AESY01";
/// Most delivery tags accepted in one `Hello`.
pub const MAX_TAGS_PER_HELLO: usize = 16;
/// Most envelope ids in one `Offer`/`Want`.
pub const MAX_OFFER_IDS: usize = 64;
/// Most envelopes carried by one `Deliver` frame. Envelopes
/// are bucket-padded (≥8 KiB), so this also bounds frame size.
pub const MAX_DELIVER_PER_FRAME: usize = 8;

/// One encounter-sync frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshFrame {
    /// "These delivery tags are mine; hand over matches."
    Hello {
        /// Current delivery tags (today + lookback epochs).
        tags: Vec<DeliveryTag>,
    },
    /// "Carry this sealed envelope for me."
    Deposit {
        /// The sealed envelope.
        envelope: SealedEnvelope,
    },
    /// Signed custody receipt for a deposit.
    Receipt {
        /// The receipt.
        receipt: CustodyReceipt,
    },
    /// Deposit refused (quota/expired/shape). Coarse on
    /// purpose: no quota oracle for probing carriers.
    Refused {
        /// Envelope that was refused.
        envelope_id: EnvelopeId,
    },
    /// "I carry these envelope ids; want any?"
    Offer {
        /// Held envelope ids.
        ids: Vec<EnvelopeId>,
    },
    /// "Send me these ids from your offer."
    Want {
        /// Requested envelope ids.
        ids: Vec<EnvelopeId>,
    },
    /// Envelopes handed to their recipient (custody ends) or
    /// to a new carrier after `Want` (hop consumed by sender).
    Deliver {
        /// The envelopes.
        envelopes: Vec<SealedEnvelope>,
    },
}

impl MeshFrame {
    /// Whether `bytes` carry the mesh-sync magic.
    #[must_use]
    pub fn is_mesh_frame(bytes: &[u8]) -> bool {
        bytes.len() >= MESH_SYNC_MAGIC.len() && &bytes[..MESH_SYNC_MAGIC.len()] == MESH_SYNC_MAGIC
    }

    fn kind(&self) -> u8 {
        match self {
            Self::Hello { .. } => 1,
            Self::Deposit { .. } => 2,
            Self::Receipt { .. } => 3,
            Self::Refused { .. } => 4,
            Self::Offer { .. } => 5,
            Self::Want { .. } => 6,
            Self::Deliver { .. } => 7,
        }
    }

    /// Encode to wire bytes: magic, kind, then kind body.
    /// Lists are `count_u16_be || items`; envelopes/receipts
    /// are `len_u32_be || bytes`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MESH_SYNC_MAGIC.to_vec();
        out.push(self.kind());
        match self {
            Self::Hello { tags } => write_ids(&mut out, tags),
            Self::Offer { ids } | Self::Want { ids } => write_ids(&mut out, ids),
            Self::Deposit { envelope } => write_blob(&mut out, &envelope.to_bytes()),
            Self::Receipt { receipt } => write_blob(&mut out, &receipt.to_bytes()),
            Self::Refused { envelope_id } => out.extend_from_slice(envelope_id),
            Self::Deliver { envelopes } => {
                out.extend_from_slice(
                    &u16::try_from(envelopes.len())
                        .unwrap_or(u16::MAX)
                        .to_be_bytes(),
                );
                for envelope in envelopes {
                    write_blob(&mut out, &envelope.to_bytes());
                }
            }
        }
        out
    }

    /// Strict decode: known kind, bounded counts, exact
    /// consumption, envelope/receipt shape validated by their
    /// own parsers.
    ///
    /// # Errors
    /// [`StoreForwardError::Invalid`] on any malformation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreForwardError> {
        if !Self::is_mesh_frame(bytes) || bytes.len() < MESH_SYNC_MAGIC.len() + 1 {
            return Err(invalid("bad mesh-sync magic"));
        }
        let mut reader = Reader {
            bytes,
            offset: MESH_SYNC_MAGIC.len(),
        };
        let kind = reader.u8()?;
        let frame = match kind {
            1 => Self::Hello {
                tags: reader.ids(MAX_TAGS_PER_HELLO)?,
            },
            2 => Self::Deposit {
                envelope: SealedEnvelope::from_bytes(reader.blob()?)?,
            },
            3 => Self::Receipt {
                receipt: CustodyReceipt::from_bytes(reader.blob()?)?,
            },
            4 => Self::Refused {
                envelope_id: reader.id()?,
            },
            5 => Self::Offer {
                ids: reader.ids(MAX_OFFER_IDS)?,
            },
            6 => Self::Want {
                ids: reader.ids(MAX_OFFER_IDS)?,
            },
            7 => {
                let count = reader.count(MAX_DELIVER_PER_FRAME)?;
                let mut envelopes = Vec::with_capacity(count);
                for _ in 0..count {
                    envelopes.push(SealedEnvelope::from_bytes(reader.blob()?)?);
                }
                Self::Deliver { envelopes }
            }
            other => return Err(invalid(&format!("unknown mesh-sync kind {other}"))),
        };
        if reader.offset != bytes.len() {
            return Err(invalid("trailing bytes in mesh-sync frame"));
        }
        Ok(frame)
    }
}

fn invalid(message: &str) -> StoreForwardError {
    StoreForwardError::Invalid(message.to_string())
}

fn write_ids(out: &mut Vec<u8>, ids: &[[u8; 16]]) {
    out.extend_from_slice(&u16::try_from(ids.len()).unwrap_or(u16::MAX).to_be_bytes());
    for id in ids {
        out.extend_from_slice(id);
    }
}

fn write_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&u32::try_from(blob.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(blob);
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], StoreForwardError> {
        let slice = self
            .bytes
            .get(
                self.offset
                    ..self
                        .offset
                        .checked_add(len)
                        .ok_or_else(|| invalid("overflow"))?,
            )
            .ok_or_else(|| invalid("mesh-sync frame truncated"))?;
        self.offset += len;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, StoreForwardError> {
        Ok(self.take(1)?[0])
    }
    fn count(&mut self, max: usize) -> Result<usize, StoreForwardError> {
        let raw = self.take(2)?;
        let count = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        if count > max {
            return Err(invalid("mesh-sync list over bound"));
        }
        Ok(count)
    }
    fn id(&mut self) -> Result<[u8; 16], StoreForwardError> {
        let mut id = [0u8; 16];
        id.copy_from_slice(self.take(16)?);
        Ok(id)
    }
    fn ids(&mut self, max: usize) -> Result<Vec<[u8; 16]>, StoreForwardError> {
        let count = self.count(max)?;
        (0..count).map(|_| self.id()).collect()
    }
    fn blob(&mut self) -> Result<&'a [u8], StoreForwardError> {
        let raw = self.take(4)?;
        let len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        self.take(len)
    }
}

/// Encounter handler: one identity + its custody store.
/// Transport-agnostic; the caller moves frames. No `Debug` derive:
/// `Identity` holds secret keys and deliberately is not `Debug`.
pub struct MeshSync {
    identity: Identity,
    store: CustodyStore,
}

impl MeshSync {
    /// Wrap an identity and custody store.
    #[must_use]
    pub fn new(identity: Identity, store: CustodyStore) -> Self {
        Self { identity, store }
    }

    /// The custody store (persistence, diagnostics).
    #[must_use]
    pub fn store(&self) -> &CustodyStore {
        &self.store
    }

    /// Mutable custody store (expiry sweeps, release).
    pub fn store_mut(&mut self) -> &mut CustodyStore {
        &mut self.store
    }

    /// Ids to offer a newly met peer (bounded).
    #[must_use]
    pub fn offer_frame(&self, now_millis: u64) -> MeshFrame {
        MeshFrame::Offer {
            ids: self
                .store
                .forward_copies(now_millis, MAX_OFFER_IDS)
                .iter()
                .map(|envelope| envelope.envelope_id)
                .collect(),
        }
    }

    /// Handle one frame from authenticated `peer_id`.
    /// Returns response frames to send back (possibly none).
    /// `Receipt`/`Refused`/`Deliver` are terminal answers and
    /// produce no response here — the caller acts on them
    /// (verify receipt, open envelopes).
    pub fn handle(&mut self, peer_id: &str, frame: MeshFrame, now_millis: u64) -> Vec<MeshFrame> {
        match frame {
            MeshFrame::Hello { tags } => {
                let envelopes = self.store.deliver(&tags, now_millis, MAX_DELIVER_PER_FRAME);
                if envelopes.is_empty() {
                    Vec::new()
                } else {
                    vec![MeshFrame::Deliver { envelopes }]
                }
            }
            MeshFrame::Deposit { envelope } => {
                let envelope_id = envelope.envelope_id;
                match self
                    .store
                    .accept(&self.identity, peer_id, envelope, now_millis)
                {
                    Ok(outcome) => vec![MeshFrame::Receipt {
                        receipt: outcome.receipt,
                    }],
                    Err(_) => vec![MeshFrame::Refused { envelope_id }],
                }
            }
            MeshFrame::Offer { ids } => {
                let want: Vec<EnvelopeId> = ids
                    .into_iter()
                    .filter(|id| !self.store.knows(id))
                    .take(MAX_OFFER_IDS)
                    .collect();
                if want.is_empty() {
                    Vec::new()
                } else {
                    vec![MeshFrame::Want { ids: want }]
                }
            }
            MeshFrame::Want { ids } => {
                let wanted: std::collections::HashSet<EnvelopeId> = ids.into_iter().collect();
                let envelopes: Vec<SealedEnvelope> = self
                    .store
                    .forward_copies(now_millis, MAX_OFFER_IDS)
                    .into_iter()
                    .filter(|envelope| wanted.contains(&envelope.envelope_id))
                    .take(MAX_DELIVER_PER_FRAME)
                    .collect();
                if envelopes.is_empty() {
                    Vec::new()
                } else {
                    vec![MeshFrame::Deliver { envelopes }]
                }
            }
            MeshFrame::Receipt { .. } | MeshFrame::Refused { .. } | MeshFrame::Deliver { .. } => {
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_forward::{CustodyPolicy, DEFAULT_TTL_MILLIS, delivery_tags_for, open, seal};

    const NOW: u64 = 1_800_000_000_000;

    fn sync() -> MeshSync {
        MeshSync::new(
            Identity::generate(),
            CustodyStore::new(CustodyPolicy::default()),
        )
    }

    #[test]
    fn frames_round_trip_and_reject_garbage() {
        let hello = MeshFrame::Hello {
            tags: vec![[1u8; 16], [2u8; 16]],
        };
        assert_eq!(MeshFrame::from_bytes(&hello.to_bytes()).unwrap(), hello);
        assert!(MeshFrame::is_mesh_frame(&hello.to_bytes()));
        assert!(!MeshFrame::is_mesh_frame(b"hello"));
        let mut trailing = hello.to_bytes();
        trailing.push(0);
        assert!(MeshFrame::from_bytes(&trailing).is_err());
        let over = MeshFrame::Hello {
            tags: vec![[0u8; 16]; MAX_TAGS_PER_HELLO + 1],
        };
        assert!(MeshFrame::from_bytes(&over.to_bytes()).is_err());
    }

    #[test]
    fn deposit_receipt_then_hello_delivers_to_recipient() {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let envelope = seal(
            &sender,
            &recipient.to_public_identity(),
            b"mesh hello",
            NOW,
            DEFAULT_TTL_MILLIS,
            4,
        )
        .unwrap();
        let mut carrier = sync();
        let responses = carrier.handle(
            "peer-a",
            MeshFrame::Deposit {
                envelope: envelope.clone(),
            },
            NOW,
        );
        assert!(matches!(responses[0], MeshFrame::Receipt { .. }));
        // Duplicate deposit is receipted, not double-stored.
        let again = carrier.handle("peer-a", MeshFrame::Deposit { envelope }, NOW);
        assert!(matches!(again[0], MeshFrame::Receipt { .. }));
        assert_eq!(carrier.store().len(), 1);

        let tags: Vec<DeliveryTag> =
            delivery_tags_for(&recipient.to_public_identity(), NOW, DEFAULT_TTL_MILLIS)
                .into_iter()
                .map(|(_, tag)| tag)
                .collect();
        let responses = carrier.handle("peer-b", MeshFrame::Hello { tags }, NOW);
        let MeshFrame::Deliver { envelopes } = &responses[0] else {
            panic!("expected Deliver");
        };
        assert_eq!(envelopes.len(), 1);
        let opened = open(&recipient, &envelopes[0], NOW).unwrap();
        assert_eq!(opened.payload, b"mesh hello");
        assert!(carrier.store().is_empty());
    }

    #[test]
    fn offer_want_moves_custody_with_hop_consumed() {
        let sender = Identity::generate();
        let recipient = Identity::generate();
        let envelope = seal(
            &sender,
            &recipient.to_public_identity(),
            b"hop",
            NOW,
            DEFAULT_TTL_MILLIS,
            4,
        )
        .unwrap();
        let mut first = sync();
        first.handle("peer-a", MeshFrame::Deposit { envelope }, NOW);
        let offer = first.offer_frame(NOW);
        let mut second = sync();
        let want = second.handle("peer-c", offer, NOW);
        assert!(matches!(want[0], MeshFrame::Want { .. }));
        let deliver = first.handle("peer-c", want.into_iter().next().unwrap(), NOW);
        let MeshFrame::Deliver { envelopes } = &deliver[0] else {
            panic!("expected Deliver");
        };
        assert_eq!(envelopes[0].hops_remaining, 3);
        // Second carrier accepts the forwarded copy.
        let receipt = second.handle(
            "peer-c",
            MeshFrame::Deposit {
                envelope: envelopes[0].clone(),
            },
            NOW,
        );
        assert!(matches!(receipt[0], MeshFrame::Receipt { .. }));
    }
}
