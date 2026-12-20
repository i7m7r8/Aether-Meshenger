# Startup instant first paint — cached chats (2026-12-20)

Owner report: app opens to an empty/"Starting…" shell; chats
appear only after full startup. Code audit of the cold path:

- `run_app` painted a busy shell, then the worker ran the
  whole `startup()` serially: store open → identity → extra
  settings → known peers/identities/fingerprints → runtime →
  **node bind (STUN probe up to ~1.5 s on mobile data)** →
  push manager → session/prekeys → seen/contact/presence/
  story/call/relay books → `init_app` (QR PNG, stickers, GIF
  rows, emoji, linked devices, then finally `refresh_chats`).
  Nothing chat-shaped painted until all of that finished.

## Fixed in this slice

1. **Cached chat list paints first** (`startup_cache_app.rs`).
   Every plain (unsearched, unfiltered) `refresh_chat_list`
   snapshots the painted rows into the encrypted store
   (`app_state` `chat_list_cache_v1`, AEAD under the store key;
   write only on change). Next launch, the startup worker
   opens the store, paints cached rows + theme + display name
   on the already-running window, then continues full startup
   reusing the same store handle. Live `refresh_chats` in
   `init_app` replaces the cached model wholesale.
   Presence/typing are never cached (no fake "online");
   callbacks are unwired during the window, so taps are
   no-ops; a passphrase-locked store paints nothing until
   unlock, then the unlock worker paints the cache before
   the bind too.
2. **Node bind parallel with book loads.** Bind (STUN/DHT)
   runs on a side thread on the app runtime handle while
   known peers / identities / fingerprints load; joined
   before invite/session construction. Bind panic degrades
   to the existing offline status instead of aborting startup.
3. **Residue sweep off the startup path** — external-handoff
   cleanup runs on its own thread.

## Honest limits

- First launch after this build has no cache yet (painted
  from the first refresh onward); a fresh install has no
  chats to cache.
- Cached preview/time/unread can be stale by whatever changed
  while the app was dead (e.g. a message that arrived via
  push wake and was stored) — corrected by the live refresh
  seconds later; presence is never stale because it is never
  cached.
- `init_app` still runs as one UI-thread block after startup
  (QR/stickers/GIF/emoji/linked-devices before wiring); the
  cached list is already on screen during it, but splitting
  `init_app` into paint-then-defer is a follow-up slice.
- Device proof owed: cold start on mobile data shows chat
  rows immediately, then live presence/ticks replace them;
  locked-store start shows unlock only, cache after unlock.
