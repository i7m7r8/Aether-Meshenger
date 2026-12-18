# Peer-relay call media (designed next step, not yet implemented)

## Problem

Calls between two peers who are both behind symmetric NAT / CGNAT cannot
connect with STUN alone: each side's server-reflexive (srflx) endpoint is
only valid toward the STUN server, not toward the peer. ICE peer-reflexive
(prflx) learning rescues many cone-NAT cases, and ICE-TCP helps when
carrier UDP is filtered, but a hard symmetric-NAT pair still fails. The
standard fix is a TURN relay — a central server, which this project
deliberately does not operate.

## Design: mutually-known peer relay (mesh-style, no central server)

Any online contact of both parties (or of one party, reachable by the
other via DHT) can relay call media:

1. **Relay discovery**: when ICE fails after restart retries, the caller
   picks a relay candidate from contacts currently online (presence
   heartbeat sighting within threshold) who are reachable from the caller
   (existing transport session / punch ACK). Relay candidates are ranked
   by measured RTT.
2. **Relay consent**: caller sends a ratchet-encrypted `relay_request`
   (callId, callee nodeId) to the relay; relay auto-accepts only for
   known contacts, with a settings toggle (default on, data-cost warning
   on metered connections) and a per-call byte cap.
3. **Media path**: caller and callee each open a WebRTC PeerConnection to
   the relay (both are outbound-initiated, so CGNAT on either side is
   fine as long as the relay itself is reachable — cone NAT or public).
   The relay forwards RTP packets between the two legs without decoding:
   implement as two PeerConnections with `RtpReceiver` -> packet copy ->
   `RtpSender` via a custom `VideoSink`/audio frame callback, or simpler
   and more robust: relay at the DTLS-SRTP packet level using a raw UDP
   forwarder bound to the two peers' reflexive endpoints learned via
   signaling (the relay never sees plaintext; SRTP stays end-to-end
   between caller and callee because ICE/DTLS runs through the forwarder
   unchanged — this is exactly how TURN works, with a peer instead of a
   server).
4. **Signaling**: caller sends callee a `relay_offer` containing the
   relay's endpoint; both sides add it as a relay candidate
   (`typ relay`) in their ICE configuration via a synthetic TURN-like
   allocation shim, or by rewriting the candidate in SDP. The raw-UDP
   forwarder variant needs no WebRTC changes: each side is told the
   relay endpoint as an additional srflx-like candidate.
5. **Accounting/limits**: relay shows a persistent notification while
   relaying, caps at one relayed call, stops on either leg ending, and
   refuses when on metered data unless the user opted in.

## Scope estimate

- Transport: relay allocation protocol (3 ratchet payload kinds), UDP
  forwarder service with per-call session table and idle timeout.
- Call engine: inject relay candidate into offer/answer SDP or ICE config.
- UI: "relaying via <name>" state on both ends + relay consent setting.
- Tests: forwarder packet routing, allocation auth (known contacts only),
  byte-cap enforcement.

## Honest limits

- Needs at least one mutually reachable online peer with a cone/public
  endpoint; two CGNAT phones with no such peer still cannot call.
- Relay peer pays the bandwidth (audio ~40 kbps, video 0.5–2 Mbps each
  way) and adds one hop of latency.
- SRTP remains end-to-end; the relay sees only encrypted packets plus
  metadata (who calls whom, timing, volume).
