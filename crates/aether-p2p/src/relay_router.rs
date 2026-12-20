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

use std::collections::HashMap;
use std::time::{Duration, Instant};

use iroh::EndpointId;

use crate::relay::{
    DATAGRAM_HEADER_BYTES, FRAME_KIND_DATAGRAM, MAX_POLICY_BYTES_PER_SEC, MAX_POLICY_SESSION_BYTES,
    MAX_POLICY_SESSION_DURATION, RELAY_FRAME_MAGIC, RelayAction, RelayConsent, RelayControl,
    RelayDropReason, RelayFeatures, RelayForward, RelayFrame, RelayService, RelaySessionId,
    RelayStats,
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

    /// Expire presence/invites/sessions; returned close frames
    /// must be delivered. Call periodically: without it, idle
    /// and lifetime closes are only noticed lazily on the next
    /// control frame (caps still cannot wedge — dispatch
    /// expires stale entries before applying them).
    pub fn tick(&mut self, now: Instant) -> Vec<RelayOutbound> {
        encode_actions(self.service.tick(now))
    }

    /// Tell the service the volunteer's link is metered or not.
    /// Going metered without `allow_on_metered` tears down every
    /// session; returned close frames must be delivered.
    pub fn set_metered(&mut self, metered: bool, now: Instant) -> Vec<RelayOutbound> {
        encode_actions(self.service.set_metered(metered, now))
    }

    /// Live load percent for the capability advertisement, so a
    /// full volunteer does not keep advertising itself as idle.
    #[must_use]
    pub fn load_percent(&self) -> u8 {
        self.service.load_percent()
    }

    /// Live sessions (pending + active).
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.service.session_count()
    }

    /// Presence registrations held.
    #[must_use]
    pub fn presence_count(&self) -> usize {
        self.service.presence_count()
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
        // Datagram flood brake: validate the header shape and
        // run the service's forwarding checks from the header
        // alone, before decoding copies up to 1 MiB of
        // ciphertext. Unknown-session / not-a-party / replay /
        // rate-limited / oversize datagrams — the flood shapes —
        // are dropped here at O(1) cost. Only a datagram that
        // will actually forward is decoded.
        if payload.get(5) == Some(&FRAME_KIND_DATAGRAM) {
            // Header: magic(5) kind(1) session(16) seq(8)
            // direction(1) ciphertext len(4).
            let header_ok = payload.len() >= DATAGRAM_HEADER_BYTES && {
                let ciphertext_len = usize::try_from(u32::from_be_bytes(
                    payload[31..35].try_into().unwrap_or([0; 4]),
                ))
                .unwrap_or(usize::MAX);
                matches!(payload[30], 0 | 1)
                    && DATAGRAM_HEADER_BYTES.checked_add(ciphertext_len) == Some(payload.len())
            };
            if !header_ok {
                return Some(RelayDispatch {
                    malformed: true,
                    ..RelayDispatch::default()
                });
            }
            let mut session_id = [0u8; 16];
            session_id.copy_from_slice(&payload[6..22]);
            let seq = u64::from_be_bytes(payload[22..30].try_into().unwrap_or([0; 8]));
            if let Some(reason) = self.service.precheck_datagram(
                from,
                RelaySessionId(session_id),
                seq,
                payload[30] == 1,
                payload.len(),
                now,
            ) {
                return Some(RelayDispatch {
                    dropped: Some(reason),
                    ..RelayDispatch::default()
                });
            }
        }
        let Ok(frame) = RelayFrame::from_bytes(payload) else {
            return Some(RelayDispatch {
                malformed: true,
                ..RelayDispatch::default()
            });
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
    /// Granted caps per bound session, with the instant the
    /// grant lapses. One client may hold several sessions
    /// through the same relay; a single caps slot would let
    /// the second `Bound` silently overwrite the first
    /// session's caps and a later close clear the wrong one.
    bound_sessions: HashMap<RelaySessionId, (BoundCaps, Instant)>,
    /// Sessions this client asked the relay to bind (or accepted
    /// an invite for) and has not seen resolved yet, with when
    /// the expectation was recorded. A `Bound` naming anything
    /// else is not ours: without this, any peer that learns a
    /// session id could forge `Bound` and make the app flush
    /// queued payloads to the forger / mark a dead route live.
    /// Expectations lapse after 24 h (a real relay's pending
    /// invite expires far sooner) so an abandoned bind cannot
    /// be resurrected by a replayed `Bound` days later.
    /// Bounded; see `note_pending`.
    pending_sessions: HashMap<RelaySessionId, Instant>,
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

/// How long an unresolved bind/accept expectation stays valid.
const PENDING_EXPECTATION_TTL: Duration = Duration::from_hours(24);
/// Bound on pending + bound session expectations per client.
const MAX_CLIENT_SESSIONS: usize = 1024;

impl RelayClient {
    /// New client for volunteer `relay` advertising `features`.
    #[must_use]
    pub fn new(relay: EndpointId, features: RelayFeatures) -> Self {
        Self {
            relay,
            features,
            presence_ttl: None,
            presence_registered_at: None,
            bound_sessions: HashMap::new(),
            pending_sessions: HashMap::new(),
        }
    }

    /// The chosen volunteer.
    #[must_use]
    pub fn relay(&self) -> EndpointId {
        self.relay
    }

    /// Granted caps when exactly one session is bound. With
    /// several bound sessions this is `None` (ambiguous) — use
    /// [`RelayClient::bound_caps_for`].
    #[must_use]
    pub fn bound_caps(&self) -> Option<BoundCaps> {
        if self.bound_sessions.len() == 1 {
            self.bound_sessions.values().next().map(|(caps, _)| *caps)
        } else {
            None
        }
    }

    /// Granted caps for one bound session, if it is bound.
    #[must_use]
    pub fn bound_caps_for(&self, session_id: RelaySessionId) -> Option<BoundCaps> {
        self.bound_sessions.get(&session_id).map(|(caps, _)| *caps)
    }

    /// Encoded `RegisterPresence` frame for the relay.
    #[must_use]
    pub fn register_presence_frame(&self) -> Vec<u8> {
        encode_control(&RelayControl::RegisterPresence {
            features: self.features,
        })
    }

    fn note_pending(&mut self, session_id: RelaySessionId) {
        // The all-zero id is the presence-keepalive sentinel
        // and can never be bound; recording it would let a
        // forged zero-id `Bound` be adopted as ours.
        if session_id.0 == [0u8; 16] {
            return;
        }
        // Anti-DoS bound only: a client with more unresolved
        // binds than this has a leak, not a legitimate burst;
        // the oldest expectation is forgotten (its `Bound`
        // will be ignored, never misattributed).
        if self.pending_sessions.len() >= MAX_CLIENT_SESSIONS
            && !self.pending_sessions.contains_key(&session_id)
            && let Some(evicted) = self
                .pending_sessions
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(id, _)| *id)
        {
            self.pending_sessions.remove(&evicted);
        }
        self.pending_sessions.insert(session_id, Instant::now());
    }

    /// Record that an invite for `session_id` was accepted, so
    /// the relay's `Bound` for it is recognised as ours. Callers
    /// using the static [`RelayClient::accept_frame`] must call
    /// this too; [`RelayClient::accept_frame_for`] does both.
    /// Only call this for an invite received from this client's
    /// relay (transport-authenticated) naming an expected
    /// initiator — recording a forged invite's session id would
    /// make its forged `Bound` look like ours.
    pub fn note_invite(&mut self, session_id: RelaySessionId) {
        self.note_pending(session_id);
    }

    /// Encoded `Bind` frame asking the relay to invite `target`.
    /// Zero caps mean "policy default". Records the session as
    /// pending so only its `Bound` is accepted by
    /// [`RelayClient::on_control`].
    #[must_use]
    pub fn bind_frame(
        &mut self,
        session_id: RelaySessionId,
        target: EndpointId,
        requested_bytes_per_sec: u32,
        requested_session_bytes: u64,
    ) -> Vec<u8> {
        self.bind_frame_with_features(
            session_id,
            target,
            requested_bytes_per_sec,
            requested_session_bytes,
            RelayFeatures {
                messaging: true,
                calls: false,
            },
        )
    }

    /// [`Self::bind_frame`] for a session carrying `features`
    /// (call media sets `calls`, which appends the feature
    /// byte an older volunteer rejects — failover, never a
    /// silent downgrade to a messaging session).
    #[must_use]
    pub fn bind_frame_with_features(
        &mut self,
        session_id: RelaySessionId,
        target: EndpointId,
        requested_bytes_per_sec: u32,
        requested_session_bytes: u64,
        features: RelayFeatures,
    ) -> Vec<u8> {
        self.note_pending(session_id);
        encode_control(&RelayControl::Bind {
            session_id,
            target,
            requested_bytes_per_sec,
            requested_session_bytes,
            features,
        })
    }

    /// Upgrade the features this client registers presence
    /// for (a client first created for messaging must start
    /// advertising call-media presence once calls use the
    /// relay, or call binds to us are refused at the
    /// volunteer). The next presence refresh carries it;
    /// callers that need it now re-register immediately.
    pub fn set_features(&mut self, features: RelayFeatures) {
        if self.features == features {
            return;
        }
        self.features = features;
        // Force the next refresh check to re-register with
        // the new feature set instead of waiting out the TTL.
        self.presence_registered_at = None;
    }

    /// Encoded `Accept` frame for an invite (target side).
    /// Prefer [`RelayClient::accept_frame_for`], which also
    /// records the pending session for `Bound` verification.
    #[must_use]
    pub fn accept_frame(session_id: RelaySessionId) -> Vec<u8> {
        encode_control(&RelayControl::Accept { session_id })
    }

    /// [`RelayClient::accept_frame`] plus pending-session
    /// recording (see [`RelayClient::note_invite`]).
    #[must_use]
    pub fn accept_frame_for(&mut self, session_id: RelaySessionId) -> Vec<u8> {
        self.note_pending(session_id);
        Self::accept_frame(session_id)
    }

    /// Feed a control frame received from the relay. Returns
    /// `true` when it changed client state (`PresenceRegistered`
    /// arms the refresh timer; `Bound` records granted caps;
    /// a `Closed`/`Reject` for a pending/bound session clears
    /// it). The caller must only feed frames from this client's
    /// relay (transport-authenticated); within that, zero or
    /// over-ceiling caps/TTLs a real relay never grants are
    /// ignored, a `Bound` for a session this client never
    /// bound/accepted (or whose expectation lapsed) is ignored,
    /// a duplicate `Bound` with different caps cannot inflate
    /// an existing grant, and a close/reject naming some other
    /// session cannot clear this session's caps.
    pub fn on_control(&mut self, control: &RelayControl, now: Instant) -> bool {
        // Lapsed expectations/grants are forgotten first, so a
        // replayed frame cannot resurrect them.
        self.pending_sessions
            .retain(|_, at| now.saturating_duration_since(*at) < PENDING_EXPECTATION_TTL);
        self.bound_sessions.retain(|_, (_, expiry)| now < *expiry);
        match control {
            RelayControl::PresenceRegistered { ttl_secs } => {
                // A real relay's presence TTL is policy-validated
                // to at most the session-duration ceiling. A
                // larger TTL would arm the refresh timer for
                // years while the relay's registration lapses in
                // minutes, silently making us unreachable.
                if *ttl_secs == 0 || u64::from(*ttl_secs) > MAX_POLICY_SESSION_DURATION.as_secs() {
                    return false;
                }
                self.presence_ttl = Some(Duration::from_secs(u64::from(*ttl_secs)));
                self.presence_registered_at = Some(now);
                true
            }
            RelayControl::Bound {
                session_id,
                granted_bytes_per_sec,
                granted_session_bytes,
                ttl_secs,
            } => {
                // Zero caps/TTL and caps over the hard policy
                // ceilings are never granted by a real relay;
                // adopting them would defeat the local byte-cap
                // and expiry defenses in `RelayPeerSession`.
                if session_id.0 == [0u8; 16]
                    || *granted_bytes_per_sec == 0
                    || *granted_bytes_per_sec > MAX_POLICY_BYTES_PER_SEC
                    || *granted_session_bytes == 0
                    || *granted_session_bytes > MAX_POLICY_SESSION_BYTES
                    || *ttl_secs == 0
                    || u64::from(*ttl_secs) > MAX_POLICY_SESSION_DURATION.as_secs()
                {
                    return false;
                }
                let caps = BoundCaps {
                    bytes_per_sec: *granted_bytes_per_sec,
                    session_bytes: *granted_session_bytes,
                    ttl_secs: *ttl_secs,
                };
                if let Some((existing, _)) = self.bound_sessions.get(session_id) {
                    // Duplicate `Bound` (retransmit) is a no-op;
                    // one carrying different caps is not a
                    // retransmit and must not inflate the grant.
                    return *existing == caps;
                }
                // Only a session we bound/accepted may record
                // caps. A forged `Bound` for an unknown session
                // is ignored, not adopted.
                if self.pending_sessions.remove(session_id).is_none() {
                    return false;
                }
                if self.bound_sessions.len() >= MAX_CLIENT_SESSIONS
                    && let Some(evicted) = self
                        .bound_sessions
                        .iter()
                        .min_by_key(|(_, (_, expiry))| *expiry)
                        .map(|(id, _)| *id)
                {
                    self.bound_sessions.remove(&evicted);
                }
                let expiry = now
                    .checked_add(Duration::from_secs(u64::from(*ttl_secs)))
                    .unwrap_or(now);
                self.bound_sessions.insert(*session_id, (caps, expiry));
                true
            }
            RelayControl::Closed { session_id, .. } | RelayControl::Reject { session_id, .. }
                if self.bound_sessions.contains_key(session_id)
                    || self.pending_sessions.contains_key(session_id) =>
            {
                self.pending_sessions.remove(session_id);
                self.bound_sessions.remove(session_id);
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
            (Some(at), Some(ttl)) => now.saturating_duration_since(at) >= ttl / 2,
            _ => true,
        }
    }
}

fn encode_control(control: &RelayControl) -> Vec<u8> {
    RelayFrame::Control(*control).to_bytes()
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
        assert_eq!(dispatch.outbound, [] as [_; 0]);
    }

    #[test]
    fn default_consent_relays_nothing() {
        let now = Instant::now();
        let mut router = RelayRouter::new(RelayConsent::default(), now);
        let client = RelayClient::new(peer(9), RelayFeatures::all());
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
        let mut client = RelayClient::new(peer(9), RelayFeatures::all());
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

    #[test]
    fn client_ignores_zero_caps_and_foreign_close() {
        let now = Instant::now();
        let mut client = RelayClient::new(peer(9), RelayFeatures::all());
        // Zero TTL presence ack arms nothing.
        assert!(!client.on_control(&RelayControl::PresenceRegistered { ttl_secs: 0 }, now));
        assert!(client.presence_refresh_due(now));
        // Zero-cap Bound records nothing.
        let session_id = RelaySessionId([7; 16]);
        assert!(!client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 0,
                granted_session_bytes: 1024,
                ttl_secs: 60,
            },
            now
        ));
        assert!(client.bound_caps().is_none());
        // A Bound for a session we never bound/accepted is a
        // forgery (or another client's session): ignored.
        assert!(!client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            now
        ));
        assert!(client.bound_caps().is_none());
        // Real Bound for our pending session, then a close for
        // another session must not clear it; the matching close
        // does.
        let _bind = client.bind_frame(session_id, peer(2), 0, 0);
        assert!(client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            now
        ));
        assert!(!client.on_control(
            &RelayControl::Closed {
                session_id: RelaySessionId([8; 16]),
                reason: crate::relay::RelayCloseReason::PeerClosed,
            },
            now
        ));
        assert!(client.bound_caps().is_some());
        assert!(client.on_control(
            &RelayControl::Closed {
                session_id,
                reason: crate::relay::RelayCloseReason::PeerClosed,
            },
            now
        ));
        assert!(client.bound_caps().is_none());
    }

    #[test]
    fn router_tick_expires_pending_and_metered_tears_down() {
        let now = Instant::now();
        let (initiator, target) = (peer(1), peer(2));
        let mut router = consenting_router(now);
        let mut client = RelayClient::new(peer(9), RelayFeatures::all());
        router.dispatch(target, &client.register_presence_frame(), now);
        let session_id = RelaySessionId([3; 16]);
        let dispatch = router
            .dispatch(initiator, &client.bind_frame(session_id, target, 0, 0), now)
            .unwrap();
        assert_eq!(dispatch.outbound.len(), 1, "invite to target");
        assert_eq!(router.session_count(), 1);
        // Pending invite (120 s TTL) expires via tick, notifying
        // the initiator.
        let outbound = router.tick(now + Duration::from_secs(121));
        assert_eq!(router.session_count(), 0);
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].peer, initiator);
        // Metered without allow_on_metered tears down a bound
        // session through the router.
        let later = now + Duration::from_secs(200);
        router.dispatch(target, &client.register_presence_frame(), later);
        router.dispatch(
            initiator,
            &client.bind_frame(session_id, target, 0, 0),
            later,
        );
        let dispatch = router
            .dispatch(target, &RelayClient::accept_frame(session_id), later)
            .unwrap();
        assert_eq!(dispatch.outbound.len(), 2, "Bound to both");
        assert_eq!(router.load_percent(), 1);
        let outbound = router.set_metered(true, later);
        assert_eq!(outbound.len(), 2, "closes to both parties");
        assert_eq!(router.session_count(), 0);
        assert_eq!(router.presence_count(), 0);
    }

    #[test]
    fn router_drops_unknown_session_datagram_from_header() {
        let now = Instant::now();
        let mut router = consenting_router(now);
        let frame = RelayFrame::Datagram(crate::relay::SealedDatagram {
            session_id: RelaySessionId([9; 16]),
            seq: 0,
            from_responder: false,
            ciphertext: vec![0; 4096],
        })
        .to_bytes();
        let dispatch = router.dispatch(peer(1), &frame, now).unwrap();
        assert_eq!(
            dispatch.dropped,
            Some(crate::relay::RelayDropReason::UnknownOrPendingSession)
        );
        assert_eq!(dispatch.outbound.len(), 0);
        // Header length field lying about the payload is
        // malformed, never decoded.
        let mut lying = frame.clone();
        lying.truncate(100);
        let dispatch = router.dispatch(peer(1), &lying, now).unwrap();
        assert!(dispatch.malformed);
    }

    #[test]
    fn client_rejects_over_ceiling_and_inflated_bound() {
        let now = Instant::now();
        let mut client = RelayClient::new(peer(9), RelayFeatures::all());
        // Presence TTL beyond any real relay policy: ignored.
        assert!(!client.on_control(
            &RelayControl::PresenceRegistered { ttl_secs: u32::MAX },
            now
        ));
        assert!(client.presence_refresh_due(now));
        let session_id = RelaySessionId([7; 16]);
        let _bind = client.bind_frame(session_id, peer(2), 0, 0);
        for bound in [
            RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: MAX_POLICY_BYTES_PER_SEC + 1,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: MAX_POLICY_SESSION_BYTES + 1,
                ttl_secs: 60,
            },
            RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: u32::MAX,
            },
        ] {
            assert!(
                !client.on_control(&bound, now),
                "over-ceiling Bound: {bound:?}"
            );
            assert!(client.bound_caps().is_none());
        }
        // The pending expectation survived the forgeries; the
        // real Bound lands.
        assert!(client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            now
        ));
        // A duplicate Bound with inflated caps cannot replace
        // the grant.
        assert!(!client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: MAX_POLICY_BYTES_PER_SEC,
                granted_session_bytes: MAX_POLICY_SESSION_BYTES,
                ttl_secs: 60,
            },
            now
        ));
        assert_eq!(client.bound_caps().unwrap().bytes_per_sec, 1024);
        // A second session through the same relay keeps its own
        // caps; closing one leaves the other.
        let second = RelaySessionId([8; 16]);
        let _bind = client.bind_frame(second, peer(3), 0, 0);
        assert!(client.on_control(
            &RelayControl::Bound {
                session_id: second,
                granted_bytes_per_sec: 2048,
                granted_session_bytes: 8192,
                ttl_secs: 60,
            },
            now
        ));
        assert!(client.bound_caps().is_none(), "ambiguous with two bound");
        assert_eq!(
            client.bound_caps_for(session_id).unwrap().bytes_per_sec,
            1024
        );
        assert_eq!(client.bound_caps_for(second).unwrap().bytes_per_sec, 2048);
        assert!(client.on_control(
            &RelayControl::Closed {
                session_id,
                reason: crate::relay::RelayCloseReason::PeerClosed,
            },
            now
        ));
        assert_eq!(client.bound_caps().unwrap().bytes_per_sec, 2048);
    }

    #[test]
    fn client_zero_and_stale_pending_bound_ignored() {
        let now = Instant::now();
        let mut client = RelayClient::new(peer(9), RelayFeatures::all());
        let _bind = client.bind_frame(RelaySessionId([0; 16]), peer(2), 0, 0);
        assert!(!client.on_control(
            &RelayControl::Bound {
                session_id: RelaySessionId([0; 16]),
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            now
        ));
        // An abandoned bind's expectation lapses: a Bound
        // replayed a day later is not adopted.
        let session_id = RelaySessionId([11; 16]);
        let _bind = client.bind_frame(session_id, peer(2), 0, 0);
        assert!(!client.on_control(
            &RelayControl::Bound {
                session_id,
                granted_bytes_per_sec: 1024,
                granted_session_bytes: 4096,
                ttl_secs: 60,
            },
            now + Duration::from_hours(25)
        ));
        assert!(client.bound_caps().is_none());
    }
}
