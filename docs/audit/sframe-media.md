# SFrame E2E group-call media encryption

Gap (from `group-call-relay-tree.md`): relay-tree hops are
DTLS-SRTP per leg, but a forwarding neighbour received each
stream's codec payload in the clear and could rewrite the
`AER1` source tag — re-attributing media to another
participant downstream.

## What landed

- Core `crates/aether-media/src/sframe.rs`: SFrame-shaped
  sealing (RFC 9605 idea, Aether suite — not wire-compatible
  with RFC 9605): header `magic || epoch u32 || counter u64`,
  ChaCha20-Poly1305 ciphertext+tag, 30 bytes overhead/packet.
  Per-sender key+salt derived with BLAKE3 from the call
  secret, call id, epoch and sender id; nonce = salt XOR
  counter; AAD binds header, call id, source id and media
  kind. Replay window 128 per (sender, epoch), marked only
  after AEAD verification. Counter bound 2^32 frames/epoch,
  then sealing refuses (drop, never plaintext).
- Pipeline (`pipeline.rs`): local capture is sealed before
  the relay source tag (`tag_local_payload(kind, …)` returns
  `None` on seal failure and the packet is dropped);
  forwarding copies the sealed bytes untouched; receivers
  open after demux and refuse plaintext/tampered/
  re-attributed/replayed payloads once armed (counted in
  `PipelineStats::sframe_{sealed,opened,dropped}_packets`).
- Key distribution (app): host generates a 32-byte secret
  (SysRng; RNG failure refuses hosting), sends it to each
  invitee as `GroupCallFrame::MediaKey` over their
  ratchet-sealed envelope channel right after the invite —
  never inside the signed invite, which roster gossip
  forwards and equivocation proofs export. Receipt is
  host-checked against the live session or pending/waiting
  invite, epoch-monotonic (same-epoch repeat is a no-op,
  rollback refused). Host rotates epoch+secret on every
  join/leave/decline and redistributes to the current
  roster; the previous epoch stays openable until the next
  rotation for packets still crossing the tree.
- Capability id `sframe_media` advertised.

## Honest limits

- Every roster member holds the call secret and can derive
  another member's sender key, so a malicious *participant*
  can forge another's stream (standard SFrame/MLS
  sender-key semantics). What this closes: non-member
  relays/recorded legs see only ciphertext, and no relay
  can make honest receivers accept altered or
  re-attributed media. Per-frame Ed25519 authorship
  signatures are implemented in core/pipeline and the app
  key distribution is wired (`sframe-authorship.md`):
  pinned authors must sign, and once the whole roster is
  pinned unpinned authors are refused — the forge-another-
  member gap closes for pinned authors, with the honest
  pre-pin / mixed-version windows documented there.
- A relay participant can decrypt what it forwards, as it
  could decode its own copy; it just cannot alter it
  undetectably.
- Pre-key window: until the host secret arrives (and with
  pre-SFrame peers, who never send one) media is
  tagged-only inside per-leg DTLS-SRTP. Once armed,
  unsealed payloads are refused, so an old peer's media
  drops rather than downgrading the call — both sides need
  this build for group media, like the other wire breaks.
- Epoch rotation races: media sealed under a new epoch can
  arrive before its key frame and is dropped (unknown
  epoch); the next packets flow once the key lands.
- Sizes/timing remain visible to relays (SFrame property);
  cover traffic is the padding layer.
- Not device-proven: multi-phone group call with relay
  forwarding + rotation is owed on hardware.

## Verification

Core tests in `sframe.rs`: round-trip + relay ciphertext,
tamper/re-attribution/kind-splice/other-call/wrong-secret
rejection without burning the genuine counter, replay vs
out-of-order, rotation grace + removed-member exclusion +
rollback refusal, counter uniqueness across kinds.
Integrated fmt/clippy/workspace test + manual CI is the
verdict (parallel-agent build-lock contention locally).
