# PQ audit: group sender keys, group-call SFrame, 1:1 call media

Date: 2026-12-21. Slice: group sender keys, group-call
SFrame/authorship, 1:1 call signalling/media key exchange —
classical-only crypto check. Hybrid ML-KEM-768+X25519 and
ML-DSA-65+Ed25519 in `aether-crypto` taken as given.

## Group messaging: no sender keys, shared key + hybrid authorship

There are no per-sender sender keys. A group holds one shared
32-byte symmetric key; messages are ChaCha20-Poly1305 under it
(AAD = group id), membership changes rotate the key and bump
the epoch, and each new key is distributed per member under
that member's 1:1 hybrid ratchet. Confidentiality is therefore
not classical-only, but a shared key authenticates *membership*,
not *which member wrote a message*. Before this slice, group
text authorship rested on the shared key plus the transport
endpoint id — classical Ed25519 — so a quantum-capable member
could derive another member's endpoint secret from its public
id, dial as them, and post as them.

Fix: the sender hybrid-signs (Ed25519 + ML-DSA-65) canonical
bytes (`group_message_signing_bytes`: domain, group id, epoch,
sender, message id, send time, text, length-prefixed) and the
3373-byte signature rides inside the group-key AEAD as an
optional inner field. A text message can carry it; a media
packet cannot (below). Receivers always verify a present
signature when the sender's signing key is known, and require
one exactly when that sender device advertised
`group_message_hybrid_auth` and its key is known. Older
receivers ignore the unknown inner field; older senders still
post. Remaining window: a sender whose signing key/capability
we do not yet hold (no 1:1 session) stays
membership-authenticated until both arrive. Group-key
distribution was already stronger (ratchet-sealed, so endpoint
impersonation alone cannot produce a valid key frame).

## Group call SFrame: confidentiality PQ-safe, authorship classical

Per-sender/per-epoch SFrame keys derive (BLAKE3) from the
host-distributed call secret, which travels only inside
ratchet-sealed envelopes — media confidentiality does not rest
on classical key exchange. But every roster member holds the
secret, so per-frame authorship uses a trailing Ed25519
signature with a pinned per-author key. The ephemeral
authorship key is announced hybrid-signed per recipient
(domain, call id, sender, recipient, key, expiry, nonce;
120 s TTL; verified against the session-established key;
first pin wins) — that announcement already *is* epoch-level
hybrid attestation of the Ed25519 key. It does not stop a
quantum-capable member deriving the Ed25519 secret from the
announced public key and forging frames. ML-DSA-65 signatures
(3309 B) cannot ride an audio packet.

Epoch-level hybrid attestation alternative, evaluated and
**not implemented**: periodic hybrid-signed checkpoints over
frame hashes (signed hash list / Merkle root per window) would
let receivers *detect* forged frames after the checkpoint —
but forged speech/video is already played by then. That is an
audit trail, not prevention, and it adds a wire frame,
loss/reorder inclusion proofs, and a response policy (banning
the genuine author on a forged frame is a DoS). TESLA-style
delayed key disclosure could give hash-based prevention but
buffers media until disclosure (latency, loss/reorder
complexity). Pairwise MACs grow with the roster and break
relay-tree forwarding. Hash-based one-time/SPHINCS signatures
are far too large per packet. Decision: keep Ed25519
authorship, documented as classical-strength; build checkpoint
attestation only if a post-hoc audit trail is ever required,
and never claim it prevents forgery.

Known windows, unchanged: media before the media key arrives
is tagged-only inside per-leg DTLS-SRTP; authorship is partial
until every joined participant is pinned; an older peer never
announces a key, so require stays off and it cannot open
signed media; the host is trusted for roster and media secret.

## 1:1 call signalling: already hybrid

The signalling envelope is ratchet-sealed and hybrid-signed
(signature required, verified against the session-established
key). Its MAC key derives from the session handshake hash,
which binds the hybrid KEM secret. Direction-separated keys,
replay window, expiry, offer binding and DTLS-fingerprint
binding all present. Not classical-only.

## 1:1 call media: DTLS-only gap, fixed by direct SFrame

Before this slice, 1:1 media rode only WebRTC DTLS-SRTP.
Hybrid-signed SDP binds the DTLS fingerprint, so an active
quantum MITM cannot substitute keys — but DTLS key exchange
is classical ECDHE, so a recorded handshake is
harvest-now-decrypt-later material for the SRTP keys.

Fix: direct SFrame sealing over DTLS-SRTP, negotiated
symmetrically. The caller adds `a=x-aether-pq-media:1` to the
offer SDP only when the callee advertised `direct_pq_media`
(device or canonical identity); the attribute rides inside
the hybrid-signed/MACed SDP, so stripping or injecting it
breaks signalling authentication. The callee arms sealing and
echoes the attribute in the answer only when the offer
carried it; the caller arms on the initial answer only —
renegotiation/ICE restart never switches media mode mid-call.
The per-call secret derives from the pairwise session
handshake hash + signalling call id + sorted peer ids
(`derive_direct_call_secret`); no secret travels. The WebRTC
stack never sees the attribute (`sanitize_remote_sdp` strips
it). The call screen names "post-quantum media" only while
sealing is actually armed.

Wire/mixed-version: both phones need this build *and* the
capability learned for PQ media; otherwise the call is plain
DTLS-SRTP exactly as before (an older peer never receives the
attribute). Group-text signatures are backward-compatible on
the wire; full protection needs updated sender + receiver and
known key/capability. Brief early-frame window: frames sent
between callee arming and caller arming (answer in flight)
drop rather than play — a short mute at connect, never
plaintext fallback.

Honest limits: the direct secret derives from the long-lived
session handshake hash (in-memory only; restart forces a
fresh hybrid handshake), so compromise of that hash while the
session lives could derive call secrets — a fresh ephemeral
hybrid KEM per call would be stronger and is a larger wire
change, not done here. Group-call authorship remains
classical-strength (above). DHT mailbox/BEP44 areas were out
of scope for this slice. Two-phone device proof is still owed
for: direct PQ audio/video/screen share, glare, fork winner,
ICE restart, relay paths, and signed group text between
updated phones.
