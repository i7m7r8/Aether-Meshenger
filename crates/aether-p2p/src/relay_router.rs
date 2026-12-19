//! Router wiring for the peer-relay engine ([`crate::relay`]).
//!
//! The relay engine is transport-agnostic; this module is the
//! missing glue between it and the node's frame channel:
//!
//! - [`is_relay_frame`] routes an incoming payload by magic
//!   prefix, exactly like [`crate::protocol::HandshakeFrame`]
//!   routing, so the app layer can hand relay frames here and
//!   everything else to the ratchet/handshake paths.
//! - [`RelayRouter::dispatch`] feeds one authenticated incoming
//!   frame into [`RelayService`] and returns the outbound frames
//!   to write on the named peers' connections, already encoded.
//!   The caller owns the connections; this module owns no
//!   sockets and never trusts a sender claimed inside a frame —
//!   `from` must be the transport-authenticated endpoint id.
//! - [`RelayClient`] is the client half: presence registration
//!   with refresh timing, bind/accept/reject/close frame
//!   builders, and tracking of the granted caps from `Bound`.
//!
//! Consent still defaults to off: a router built from
//! [`RelayConsent::default`] forwards nothing and its dispatch
//! returns no actions for bind attempts.

use std::time::{Duration, Instant};

use iroh::EndpointId;

use crate::relay::{
    RELAY_FRAME_MAGIC, RelayAction, RelayConsent, RelayControl, RelayDropReason, RelayFeatures,
    RelayForward, RelayFrame, RelayService, RelaySessionId, RelayStats,
};

/// Whether `payload` is a relay frame (control or datagram).
/// Relay frames share the aether ALPN frame channel with
/// handshake and ratchet frames; the magic prefix is the
/// discriminator. A ratchet frame starts with a random AEAD
/// nonce and a handshake frame with `YZHSv1`, so neither
/// collides in practice; a colliding ratchet frame would fail
/// strict relay decoding and be dropped, never misrouted into
/// the ratchet.
#[must_use]
pub fn is_relay_frame(payload: &[u8]) -> bool {
    payload.len() >= RELAY_FRAME_MAGIC.len()
        && payload[..RELAY_FRAME_MAGIC.len()] == RELAY_FRAME_MAGIC
}

/// One outbound frame the caller must write to `peer`'s
/// connection (dialing first if no live connection exists).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayOutbound {
    /// Destination endpoint id.
    pub peer: EndpointId,
    /// Encoded relay frame bytes.
    pub frame: Vec<u8>,
}

/// Outcome of dispatching one incoming relay frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayDispatch {
    /// Frames to send onward (invites, bounds, forwarded
    /// datagrams, closes).
    pub outbound: Vec<RelayOutbound>,
    /// Set when a datagram was dropped instead of forwarded.
    pub dropped: Option<RelayDropReason>,
    /// Set when the frame failed strict decoding.
    pub malformed: bool,
}

/// Volunteer-side router: owns the [`RelayService`] policy
/// engine and translates between wire bytes and its actions.
#[derive(Debug)]
pub struct RelayRouter {
    service: RelayService,
}

impl RelayRouter {
    /// Build a router from explicit consent. Default consent
    /// relays nothing.
    #[must_use]
    pub fn new(consent: RelayConsent, now: Instant) -> Self {
        Self {
            service: RelayService::new(consent, now),
        }
    }

    /// Apply new consent (opt-in, policy change, or revoke).
    /// Revoking tears down every session; the returned frames
    /// (closes) must still be delivered to the peers.
    pub fn set_consent(&mut self, consent: RelayConsent, now: Instant) -> Vec<RelayOutbound> {
        encode_actions(self.service.set_consent(consent, now))
    }

    /// Counters for diagnostics/settings UI.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        self.service.stats()
    }

    /// Dispatch one incoming payload from transport-authenticated
    /// `from`. Non-relay payloads return `None` so the caller can
    /// route them elsewhere; relay payloads always return a
    /// dispatch (possibly empty, possibly a drop/malformed note).
    pub fn dispatch(
        &mut self,
        from: EndpointId,
        payload: &[u8],
        now: Instant,
    ) -> Option<RelayDispatch> {
        if !is_relay_frame(payload) {
            return None;
        }
        let frame = match RelayFrame::from_bytes(payload) {
            Ok(frame) => frame,
            Err(_) => {
                return Some(RelayDispatch {
                    malformed: true,
                    ..RelayDispatch::default()
                });
            }
        };
        Some(match frame {
            RelayFrame::Control(control) => RelayDispatch {
                outbound: encode_actions(self.service.handle_control(from, control, now)),
                ..RelayDispatch::default()
            },
            RelayFrame::Datagram(datagram) => {
                match self.service.handle_datagram(from, datagram, now) {
                    RelayForward::Forward { to, datagram } => RelayDispatch {
                        outbound: vec![RelayOutbound {
                            peer: to,
                            frame: RelayFrame::Datagram(datagram).to_bytes(),
                        }],
                        ..RelayDispatch::default()
                    },
                    RelayForward::Drop(reason) => RelayDispatch {
                        dropped: Some(reason),
                        ..RelayDispatch::default()
                    },
                }
            }
        })
    }
}

fn encode_actions(actions: Vec<RelayAction>) -> Vec<RelayOutbound> {
    actions
        .into_iter()
        .map(|action| match action {
            RelayAction::SendTo { peer, frame } => RelayOutbound {
                peer,
                frame: frame.to_bytes(),
            },
        })
        .collect()
}

/// Client half of a relay session: presence refresh timing and
/// control-frame builders for one chosen relay volunteer.
/// Session sealing itself lives in
/// [`crate::relay::RelayPeerSession`].
#[derive(Debug)]
pub struct RelayClient {
    relay: EndpointId,
    features: RelayFeatures,
    presence_ttl: Option<Duration>,
    presence_registered_at: Option<Instant>,
    bound: Option<BoundCaps>,
}

/// Caps granted by the relay in `Bound`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundCaps {
    /// Granted rate cap, bytes/sec per direction.
    pub bytes_per_sec: u32,
    /// Granted total byte cap, both directions.
    pub session_bytes: u64,
    /// Session lifetime from `Bound`, seconds.
    pub ttl_secs: u32,
}

impl RelayClient {
    /// New client for volunteer `relay` advertising `features`.
    #[must_use]
    pub fn new(relay: EndpointId, features: RelayFeatures) -> Self {
        Self {
            relay,
            features,
            presence_ttl: None,
            presence_registered_at: None,
            bound: None,
        }
    }

    /// The chosen volunteer.
    #[must_use]
    pub fn relay(&self) -> EndpointId {
        self.relay
    }

    /// Granted caps once `Bound` arrived.
    #[must_use]
    pub fn bound_caps(&self) -> Option<BoundCaps> {
        self.bound
    }

    /// Encoded `RegisterPresence` frame for the relay.
    #[must_use]
    pub fn register_presence_frame(&self) -> Vec<u8> {
        encode_control(&RelayControl::RegisterPresence {
            features: self.features,
        })
    }

    /// Encoded `Bind` frame asking the relay to invite `target`.
    /// Zero caps mean "policy default".
    #[must_use]
    pub fn bind_frame(
        &self,
        session_id: RelaySessionId,
        target: EndpointId,
        requested_bytes_per_sec: u32,
        requested_session_bytes: u64,
    ) -> Vec<u8> {
        encode_control(&RelayControl::Bind {
            session_id,
            target,
            requested_bytes_per_sec,
            requested_session_bytes,
        })
    }

    /// Encoded `Accept` frame for an invite (target side).
    #[must_use]
    pub fn accept_frame(session_id: RelaySessionId) -> Vec<u8> {
        encode_control(&RelayControl::Accept { session_id })
    }

    /// Feed a control frame received from the relay. Returns
    /// `true` when it changed client state (`PresenceRegistered`
    /// arms the refresh timer; `Bound` records granted caps;
    /// `Closed` clears them).
    pub fn on_control(&mut self, control: &RelayControl, now: Instant) -> bool {
        match control {
            RelayControl::PresenceRegistered { ttl_secs } => {
                self.presence_ttl = Some(Duration::from_secs(u64::from(*ttl_secs)));
                self.presence_registered_at = Some(now);
                true
            }
            RelayControl::Bound {
                granted_bytes_per_sec,
                granted_session_bytes,
                ttl_secs,
                ..
            } => {
                self.bound = Some(BoundCaps {
                    bytes_per_sec: *granted_bytes_per_sec,
                    session_bytes: *granted_session_bytes,
                    ttl_secs: *ttl_secs,
                });
                true
            }
            RelayControl::Closed { .. } => {
                self.bound = None;
                true
            }
            _ => false,
        }
    }

    /// Whether presence must be re-registered now (never
    /// registered, or past half the granted TTL — refreshing at
    /// half-life keeps presence alive across one lost frame).
    #[must_use]
    pub fn presence_refresh_due(&self, now: Instant) -> bool {
        match (self.presence_registered_at, self.presence_ttl) {
            (Some(at), Some(ttl)) => now.duration_since(at) >= ttl / 2,
            _ => true,
        }
    }
}

fn encode_control(control: &RelayControl) -> Vec<u8> {
    RelayFrame::Control(control.clone()).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{RelayAudience, RelayPolicy};

    fn peer(byte: u8) -> EndpointId {
        // Valid Ed25519 public keys for test endpoint ids:
        // derive from fixed secret seeds via iroh re-export path
        // used elsewhere in this crate's tests.
        let secret = iroh::SecretKey::from_bytes(&[byte; 32]);
        secret.public()
    }

    fn consenting_router(now: Instant) -> RelayRouter {
        let consent = RelayConsent::opt_in(RelayPolicy::default(), RelayAudience::Anyone).unwrap();
        RelayRouter::new(consent, now)
    }

    #[test]
    fn non_relay_payloads_are_not_dispatched() {
        let now = Instant::now();
        let mut router = consenting_router(now);
        assert!(router.dispatch(peer(1), b"hello", now).is_none());
        assert!(!is_relay_frame(b"YZHSv1...."));
    }

    #[test]
    fn malformed_relay_frame_is_noted_not_panicked() {
        let now = Instant::now();
        let mut router = consenting_router(now);
        let mut bad = RELAY_FRAME_MAGIC.to_vec();
        bad.extend_from_slice(&[99, 1, 2]);
        let dispatch = router.dispatch(peer(1), &bad, now).unwrap();
        assert!(dispatch.malformed);
        assert!(dispatch.outbound.is_empty());
    }

    #[test]
    fn default_consent_relays_nothing() {
        let now = Instant::now();
        let mut router = RelayRouter::new(RelayConsent::default(), now);
        let client = RelayClient::new(peer(9), RelayFeatures::default());
        let frame = client.register_presence_frame();
        let dispatch = router.dispatch(peer(1), &frame, now).unwrap();
        // No presence granted without consent: no outbound
        // PresenceRegistered (empty or a refusal only).
        for outbound in &dispatch.outbound {
            let decoded = RelayFrame::from_bytes(&outbound.frame).unwrap();
            assert!(!matches!(
                decoded,
                RelayFrame::Control(RelayControl::PresenceRegistered { .. })
            ));
        }
    }

    #[test]
    fn presence_registration_round_trips_through_router_and_client() {
        let now = Instant::now();
        let mut router = consenting_router(now);
        let mut client = RelayClient::new(peer(9), RelayFeatures::default());
        assert!(client.presence_refresh_due(now));
        let dispatch = router
            .dispatch(peer(1), &client.register_presence_frame(), now)
            .unwrap();
        assert_eq!(dispatch.outbound.len(), 1);
        assert_eq!(dispatch.outbound[0].peer, peer(1));
        let RelayFrame::Control(control) =
            RelayFrame::from_bytes(&dispatch.outbound[0].frame).unwrap()
        else {
            panic!("expected control frame");
        };
        assert!(matches!(control, RelayControl::PresenceRegistered { .. }));
        assert!(client.on_control(&control, now));
        assert!(!client.presence_refresh_due(now));
    }
}
