//! slice10: push-endpoint rotation re-exchange.
//!
//! # Problem
//!
//! A GMS registration token rotates (Play services refresh,
//! reinstall, key rotation) and a `UnifiedPush` distributor
//! can re-issue its endpoint. The public carriers heal
//! themselves — the new `UnifiedPush` endpoint is republished
//! in the DHT record/invite — but a **GMS endpoint only ever
//! travels inside the encrypted session** to accepted
//! contacts (it carries wake keys; see `gms`). Before this
//! module nothing re-exchanged it: after a rotation every
//! contact kept pinging the dead token forever, and the
//! killed-app wake silently stopped working while Settings
//! still showed push healthy.
//!
//! # Design
//!
//! Every endpoint change bumps a monotonic **generation**
//! (persisted in [`crate::PushState`]). The owner sends an
//! [`EndpointExchange`] frame over each accepted contact's
//! existing encrypted session; the receiver applies it only
//! when the generation is newer than the one it holds for
//! that peer ([`ExchangeBook`]), stores the endpoint on the
//! contact record, and the next wake uses the new endpoint.
//! Rotation is also re-exchanged periodically and on contact
//! accept, so a peer who was offline for the rotation frame
//! still heals on the next round — the frame is idempotent
//! and stale generations are dropped, never rolled back.
//!
//! The exchange frame itself is sealed by the session (the
//! app sends it as a ratchet custom frame); this module owns
//! the codec, the generation book, and the rotation driver
//! shape. [`drive_rotation`] is transport-generic so the
//! whole rotation → re-exchange → peer-wake path is tested
//! end to end with a mock transport: no token ever appears
//! in a log line or a Debug output (endpoint strings are
//! secret-carrying and redacted).

use std::collections::HashMap;

use aether_crypto::SecretString;
use serde::{Deserialize, Serialize};

use crate::{PushEndpoint, PushError, WakeKind};

/// Custom-frame kind for the endpoint exchange (app wiring
/// sends it ratchet-sealed; unknown kinds are ignored by
/// older builds, which simply keep the old endpoint).
pub const ENDPOINT_EXCHANGE_KIND: &str = "push_endpoint_exchange";
/// Periodic re-exchange cadence: heals peers who missed the
/// rotation frame (offline, session not yet established).
pub const ENDPOINT_REEXCHANGE_MILLIS: u64 = 6 * 60 * 60 * 1_000;

/// One endpoint-exchange frame payload (JSON inside the
/// sealed custom frame). Carries the endpoint in
/// contact-string encoding — for GMS that includes wake
/// keys, which is exactly why this frame only ever travels
/// inside the encrypted session to accepted contacts.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointExchange {
    /// Wire version (1).
    pub version: u8,
    /// Monotonic endpoint generation of the sender.
    pub generation: u64,
    /// Endpoint kind tag (`"gms"` / `"unifiedpush"`), for
    /// receiver-side bookkeeping without parsing secrets.
    pub endpoint_kind: String,
    /// Contact-string endpoint, or empty when the sender
    /// cleared push (notifications off): receivers drop the
    /// stored endpoint instead of pinging a dead one.
    pub endpoint_contact: SecretString,
    /// Sender clock (unix millis), informational.
    pub sent_millis: u64,
}

impl std::fmt::Debug for EndpointExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointExchange")
            .field("generation", &self.generation)
            .field("endpoint_kind", &self.endpoint_kind)
            .finish_non_exhaustive()
    }
}

impl EndpointExchange {
    /// Build an exchange frame for `endpoint` (`None` =
    /// cleared) at `generation`.
    ///
    /// # Errors
    /// When the endpoint has no contact-string encoding.
    pub fn new(
        generation: u64,
        endpoint: Option<&PushEndpoint>,
        sent_millis: u64,
    ) -> Result<Self, PushError> {
        let (kind, contact) = match endpoint {
            Some(endpoint) => (
                match endpoint {
                    PushEndpoint::Gms { .. } => "gms",
                    PushEndpoint::UnifiedPush { .. } => "unifiedpush",
                    PushEndpoint::Fcm { .. } => "fcm",
                }
                .to_string(),
                endpoint.to_contact_string().ok_or_else(|| {
                    PushError::InvalidEndpoint(
                        "endpoint cannot be carried in an exchange frame".into(),
                    )
                })?,
            ),
            None => ("none".to_string(), String::new()),
        };
        Ok(Self {
            version: 1,
            generation,
            endpoint_kind: kind,
            endpoint_contact: contact.into(),
            sent_millis,
        })
    }

    /// The carried endpoint: `Some(None)` = sender cleared
    /// push, `Some(Some(endpoint))` = new endpoint, `None` =
    /// malformed frame (refuse whole).
    #[must_use]
    pub fn endpoint(&self) -> Option<Option<PushEndpoint>> {
        if self.version != 1 {
            return None;
        }
        if self.endpoint_contact.expose_secret().is_empty() {
            return Some(None);
        }
        PushEndpoint::from_contact_str(self.endpoint_contact.expose_secret()).map(Some)
    }

    /// Serialise for the sealed custom frame payload.
    ///
    /// # Errors
    /// On serialisation failure (never expected for this
    /// shape).
    pub fn to_payload_json(&self) -> Result<String, PushError> {
        serde_json::to_string(self).map_err(PushError::InvalidState)
    }

    /// Parse a sealed custom frame payload.
    #[must_use]
    pub fn from_payload_json(payload: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_str(payload).ok()?;
        parsed.endpoint()?;
        Some(parsed)
    }
}

/// Receiver-side generation book: the newest exchange
/// generation applied per peer. Stale or replayed frames
/// (older generation, e.g. a queued pre-rotation frame
/// landing late) are dropped so the endpoint never rolls
/// back to a dead token.
/// One held exchange stamp. Serialises as a struct; the
/// legacy bare-generation form (pre-completion builds) still
/// parses via the untagged legacy arm, with `sent_millis`
/// unknown (0), so an upgraded book keeps its rollback
/// protection instead of resetting to empty.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum HeldStamp {
    Stamped { generation: u64, sent_millis: u64 },
    Legacy(u64),
}

impl HeldStamp {
    const fn generation(self) -> u64 {
        match self {
            Self::Stamped { generation, .. } | Self::Legacy(generation) => generation,
        }
    }
    const fn sent_millis(self) -> u64 {
        match self {
            Self::Stamped { sent_millis, .. } => sent_millis,
            Self::Legacy(_) => 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExchangeBook {
    generations: HashMap<String, HeldStamp>,
}

impl ExchangeBook {
    /// An empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `generation` from `peer_id` is newer than
    /// what we hold (or the first we have seen).
    #[must_use]
    pub fn is_newer(&self, peer_id: &str, generation: u64) -> bool {
        self.is_newer_stamped(peer_id, generation, 0)
    }

    /// slice10 completion (generation-0 / reinstall): the
    /// generation alone cannot order two installs of the
    /// same peer — a reinstall restarts its counter, so its
    /// fresh endpoint arrived at generation 0/1 and was
    /// dropped as stale forever, leaving contacts pinging
    /// the dead pre-reinstall token. The sealed frame's
    /// `sent_millis` breaks an equal-generation tie: a
    /// strictly later stamp at the same generation is the
    /// newer install/endpoint, while a replayed queued
    /// frame carries its original (older or equal) stamp
    /// and is still dropped. A lower generation is always
    /// stale, however fresh its stamp claims to be.
    #[must_use]
    pub fn is_newer_stamped(&self, peer_id: &str, generation: u64, sent_millis: u64) -> bool {
        self.generations.get(peer_id).is_none_or(|held| {
            generation > held.generation()
                || (generation == held.generation()
                    && sent_millis > 0
                    && sent_millis > held.sent_millis())
        })
    }

    /// Record an applied generation. Returns false (and
    /// records nothing) for a stale/replayed frame.
    pub fn apply(&mut self, peer_id: &str, generation: u64) -> bool {
        self.apply_stamped(peer_id, generation, 0)
    }

    /// [`Self::apply`] with the frame's `sent_millis` tie-break
    /// (see [`Self::is_newer_stamped`]).
    pub fn apply_stamped(&mut self, peer_id: &str, generation: u64, sent_millis: u64) -> bool {
        if !self.is_newer_stamped(peer_id, generation, sent_millis) {
            return false;
        }
        self.generations.insert(
            peer_id.to_string(),
            HeldStamp::Stamped {
                generation,
                sent_millis,
            },
        );
        true
    }

    /// The generation held for a peer, if any.
    #[must_use]
    pub fn generation_for(&self, peer_id: &str) -> Option<u64> {
        self.generations.get(peer_id).map(|held| held.generation())
    }
}

/// Whether an endpoint change is a rotation worth a
/// re-exchange round: any change of the contact-string form
/// (new token, new keys, cleared, first registration).
/// Identical re-registration (the periodic supervisor round
/// returning the same token) is not a rotation and must not
/// spam every contact.
#[must_use]
pub fn is_rotation(old: Option<&PushEndpoint>, new: Option<&PushEndpoint>) -> bool {
    let old_form = old.and_then(PushEndpoint::to_contact_string);
    let new_form = new.and_then(PushEndpoint::to_contact_string);
    old_form != new_form
}

/// Transport seam for the rotation driver: how an exchange
/// frame reaches a peer, and how a wake ping is fired. The
/// app implements this over the ratchet session + push
/// sender; tests implement it with a recording mock, which
/// is what makes rotation → re-exchange → peer-wake
/// testable end to end without a network.
pub trait ExchangeTransport {
    /// Deliver one sealed exchange frame to a peer.
    /// Returns whether it was queued.
    fn send_exchange(&mut self, peer_id: &str, exchange: &EndpointExchange) -> bool;
    /// Fire one wake ping at an endpoint. Returns whether
    /// it was sent.
    fn send_wake(&mut self, endpoint: &PushEndpoint, kind: WakeKind) -> bool;
}

/// Outcome of one rotation round, for logging (counts only,
/// never endpoints/tokens).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Peers the exchange was queued to.
    pub exchanged: usize,
    /// Peers whose send failed to queue (healed by the
    /// periodic re-exchange).
    pub failed: usize,
}

/// Drive one rotation: build the exchange frame at
/// `generation` and send it to every peer. A frame that
/// cannot be built sends nothing and reports zero — the
/// caller logs and the periodic round retries.
pub fn drive_rotation<T: ExchangeTransport>(
    transport: &mut T,
    peers: &[String],
    generation: u64,
    endpoint: Option<&PushEndpoint>,
    sent_millis: u64,
) -> RotationReport {
    let Ok(exchange) = EndpointExchange::new(generation, endpoint, sent_millis) else {
        return RotationReport::default();
    };
    let mut report = RotationReport::default();
    for peer_id in peers {
        if transport.send_exchange(peer_id, &exchange) {
            report.exchanged += 1;
        } else {
            report.failed += 1;
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gms_endpoint(token: &str) -> PushEndpoint {
        // Real GMS keys so the contact-string validation
        // passes exactly as in production.
        let keys = crate::GmsKeys::generate().unwrap();
        PushEndpoint::Gms {
            token: token.into(),
            vapid_private: keys.vapid_private.clone(),
            subscription_public: keys.subscription_public_b64url().unwrap(),
            auth_secret: keys.auth_secret.clone(),
        }
    }

    /// Recording mock transport + a mock peer that applies
    /// exchanges through the real [`ExchangeBook`] and wakes
    /// through the same transport: the full rotation path
    /// with no network.
    #[derive(Default)]
    struct MockTransport {
        exchanges: Vec<(String, EndpointExchange)>,
        wakes: Vec<(String, WakeKind)>,
        fail_peers: Vec<String>,
    }

    impl ExchangeTransport for MockTransport {
        fn send_exchange(&mut self, peer_id: &str, exchange: &EndpointExchange) -> bool {
            if self.fail_peers.iter().any(|peer| peer == peer_id) {
                return false;
            }
            self.exchanges.push((peer_id.to_string(), exchange.clone()));
            true
        }

        fn send_wake(&mut self, endpoint: &PushEndpoint, kind: WakeKind) -> bool {
            // Record only the kind tag + a hash of the form:
            // the mock, like production logs, never holds a
            // raw token in its records.
            let form = endpoint.to_contact_string().unwrap_or_default();
            self.wakes
                .push((format!("{}:{}", endpoint.kind(), form.len()), kind));
            true
        }
    }

    #[test]
    fn rotation_reexchange_then_peer_wake_uses_new_endpoint() {
        let old = gms_endpoint("old-token-aaaaaaaa");
        let new = gms_endpoint("new-token-bbbbbbbb");
        assert!(is_rotation(Some(&old), Some(&new)));
        assert!(!is_rotation(Some(&old), Some(&old.clone())));

        // Peer state before rotation: generation 3, old
        // endpoint stored.
        let mut book = ExchangeBook::new();
        assert!(book.apply("owner", 3));
        let mut peer_endpoint = Some(old.clone());
        assert_eq!(peer_endpoint, Some(old.clone()));

        // Owner rotates to generation 4 and re-exchanges.
        let mut transport = MockTransport::default();
        let report = drive_rotation(
            &mut transport,
            &["peer-a".to_string(), "peer-b".to_string()],
            4,
            Some(&new),
            1_800_000_000_000,
        );
        assert_eq!(
            report,
            RotationReport {
                exchanged: 2,
                failed: 0
            }
        );

        // Peer applies the frame through the real codec +
        // generation book, then wakes the owner: the wake
        // must target the NEW endpoint form.
        let (_, frame) = &transport.exchanges[0];
        let parsed = EndpointExchange::from_payload_json(&frame.to_payload_json().unwrap())
            .expect("frame round-trips");
        assert!(book.apply("owner", parsed.generation));
        peer_endpoint = parsed.endpoint().expect("well-formed");
        assert_eq!(peer_endpoint, Some(new.clone()));
        assert!(transport.send_wake(peer_endpoint.as_ref().unwrap(), WakeKind::Message));
        assert_eq!(transport.wakes.len(), 1);

        // A replayed pre-rotation frame (generation 3, old
        // token) landing late is dropped: no rollback.
        let stale = EndpointExchange::new(3, Some(&old), 1_800_000_000_000).unwrap();
        assert!(!book.apply("owner", stale.generation));
        assert_eq!(book.generation_for("owner"), Some(4));

        // Clearing push (notifications off) exchanges as an
        // explicit empty endpoint at the next generation.
        let cleared = EndpointExchange::new(5, None, 1_800_000_000_000).unwrap();
        assert_eq!(cleared.endpoint(), Some(None));
        assert!(book.apply("owner", cleared.generation));
    }

    #[test]
    fn equal_generation_later_stamp_heals_reinstall_replay_dropped() {
        // slice10 completion: generation-0 first install,
        // then a reinstall also at generation 0 with a later
        // stamp must apply; replaying either frame (equal /
        // older stamp) or a lower generation must not.
        let mut book = ExchangeBook::new();
        assert!(book.apply_stamped("owner", 0, 1_000));
        assert!(!book.apply_stamped("owner", 0, 1_000), "exact replay");
        assert!(!book.apply_stamped("owner", 0, 500), "older queued frame");
        assert!(book.apply_stamped("owner", 0, 2_000), "reinstall heals");
        assert!(
            !book.apply_stamped("owner", 0, 1_500),
            "pre-reinstall replay"
        );
        assert!(book.apply_stamped("owner", 1, 1_600), "rotation still wins");
        assert!(
            !book.apply_stamped("owner", 0, 9_999),
            "lower gen always stale"
        );
        assert_eq!(book.generation_for("owner"), Some(1));
        // Legacy persisted form (bare generation) still parses
        // and keeps rollback protection; a stamped frame at
        // the same generation then heals it.
        let mut legacy: ExchangeBook =
            serde_json::from_str(r#"{"generations":{"owner":3}}"#).unwrap();
        assert_eq!(legacy.generation_for("owner"), Some(3));
        assert!(!legacy.apply("owner", 3));
        assert!(legacy.apply_stamped("owner", 3, 5_000));
        assert!(!legacy.apply_stamped("owner", 3, 5_000));
    }

    #[test]
    fn failed_exchange_is_counted_and_frame_never_leaks_token() {
        let new = gms_endpoint("secret-token-cccc");
        let mut transport = MockTransport {
            fail_peers: vec!["peer-b".to_string()],
            ..Default::default()
        };
        let report = drive_rotation(
            &mut transport,
            &["peer-a".to_string(), "peer-b".to_string()],
            1,
            Some(&new),
            1_800_000_000_000,
        );
        assert_eq!(
            report,
            RotationReport {
                exchanged: 1,
                failed: 1
            }
        );
        let frame = &transport.exchanges[0].1;
        assert!(!format!("{frame:?}").contains("secret-token"));
        // Malformed payloads refuse whole.
        assert!(EndpointExchange::from_payload_json("{\"version\":9}").is_none());
        assert!(EndpointExchange::from_payload_json("not json").is_none());
    }
}
