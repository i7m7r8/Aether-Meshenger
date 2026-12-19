# Incoming message flood audit

Scope: what bounds a peer (or many fresh identities) flooding
incoming messages — storage, notifications, UI, receipts,
transport queue. Call ringing already had its own guard
(`incoming_flood_app`); this audit covers messages.

## Already bounded before this slice

- Transport frame cap 16 MiB; fragment reassembly bounded
  per peer (32 MiB / 8 streams) and globally (64 MiB / 32),
  60 s TTL, deduped (`aether-p2p/src/fragment.rs`).
- 32 streams per connection; incoming frame channel is
  bounded (128) with backpressure into the stream tasks.
- Blocked peers dropped before any processing.
- Per-chat mute, notification profiles, open-chat and
  notifications-toggle rules gate notification display.
- Stories, polls, view-once, store-forward custody and
  relay forwarding all carry their own caps/quotas.
- UI refresh is targeted per conversation (no full cascade
  per message); chunk progress refresh throttled to 500 ms.

## Gaps found and fixed in this slice

1. **Notification re-alert flood.** Every accepted 1:1 /
   group / poll message re-posted its conversation
   notification and Android re-alerted (sound, vibration,
   heads-up) each time — no `onlyAlertOnce`, no budget.
   A message-per-second peer (or an offline backlog
   arriving at once) buzzed indefinitely.
   Fix: `message_flood_app` — 3 alerting posts per peer
   per minute, 12 globally (identity rotation does not
   reset the budget); over budget the post becomes a
   silent `onlyAlertOnce` count update, coalesced to one
   per 5 s per conversation, then suppressed. Messages
   are never dropped by the guard: storage, unread count
   and delivered receipts are unchanged. Desktop
   `notify-send` cannot replace silently, so silent
   updates are coalesced away there.
2. **Oversized incoming text.** The composer caps sends at
   64 KiB, but the receiver accepted text up to the
   16 MiB frame cap — multi-megabyte "text" rows into
   history and the search index, one per frame.
   Fix: receiver-side 64 KiB cap on direct ratchet text
   (`MAX_INCOMING_TEXT_BYTES` in `aether-messaging`) and
   on group-message text in the app handler.

## Honest remaining limits (not faked, not fixed here)

- **Storage volume:** an accepted contact can still send
  many in-cap (≤64 KiB) messages and grow history/index
  without a per-peer storage quota. Dropping authenticated
  messages silently would lose data the sender believes
  delivered (no server queue, no sent-unreceipted retry
  protocol), so a real fix needs either a retry/429-style
  protocol frame or a user-visible quarantine — a product
  decision, not a silent cap.
- **Receipt amplification:** each incoming message earns
  one delivered-receipt dial back. Bounded by the same
  frame rate the peer sustains; coalescing receipts would
  break per-message ticks.
- **File-transfer state:** incoming chunk/header frames
  create reassembler/download entries keyed by transfer
  id with no count cap in the app layer (the messaging
  crate's `DownloadState` caps size, the app path buffers
  in RAM). A peer minting transfer ids grows those maps.
  Needs a bounded LRU/TTL in the app transfer path —
  left for the transfer slice because that code is under
  parallel edit; do not claim it bounded.
- **Connection count:** streams per connection are capped
  (32); concurrent connections/identities are bounded
  only by iroh defaults and the 128-frame channel
  backpressure, not by an app-level admission limit.
- Guard state is in-memory: app restart resets the alert
  window (deliberate, same as the ring guard).

## Verification

- Guard unit tests: burst-then-coalesce, global
  identity-rotation bound, conversation-ledger cap,
  backwards clock.
- Integrated fmt/clippy `-D warnings`/workspace test +
  Android cross-check are the integrator's verdict
  (parallel-agent build-lock contention); JNI signature
  gained one boolean (`silentUpdate`) — Java and Rust
  sides changed together.
- Device proof owed: flood one chat from a second phone,
  confirm three alerts then silent count updates, unread
  badge exact, no message lost.
