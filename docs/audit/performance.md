# Performance audit — startup / scroll / memory (2026-12-19)

Signal-smoothness pass over `aether-app` + `aether-store`. Code-level
audit (no device profile available in this VM); every claim below is
tied to a call site, not a benchmark.

## Fixed in this slice

1. **Chat list decrypted every message of every chat, per refresh.**
   `refresh_chats` called `list_messages_for(id).last()` per
   conversation — full history decrypt + sort to show one preview
   line, on every send/receive/typing refresh (14 call sites).
   New `Store::last_message_for` reads the final `msg_by_conv` index
   entry (keys sort by zero-padded send time) and decrypts one
   record. O(total messages) → O(chats). Test extended in
   `list_messages_for_uses_conversation_index`.
2. **Image bubbles decoded full camera frames on the UI thread,
   every refresh.** `message_image` loaded the original file
   (up to 8 MiB, often 4000×3000 ≈ 48 MiB RGBA) for each image row
   each time `refresh_messages` ran (18 call sites), and
   `load_image_path` read the file twice when EXIF-rotated.
   Now: 720 px bubble thumbnails (EXIF applied), cached by
   path+size+mtime, cap 48 entries, dropped whole when full.
   Full-screen viewer still loads full resolution. Picker rows
   (`asset_items`, decoded synchronously at startup) use the same
   thumbnail decode.

## Findings not fixed here (next slices, in impact order)

1. **No list virtualization.** Chat list, messages, contacts,
   call history, gallery are `Flickable` + `for` in `app.slint` —
   every row delegate exists even off-screen. Signal recycles.
   Slint `ListView` virtualizes; migrating messages + chats is
   the single biggest scroll/memory win for long histories, but
   it changes geometry-test assumptions, so it is its own slice.
2. **Unbounded history load.** `refresh_messages` loads the whole
   conversation (`session.history` → `list_messages_for`) and
   rebuilds the whole model on each event. `list_messages_for_paged`
   exists in the store but the UI never pages. Needs a windowed
   model + "load earlier" affordance (never silently drop older
   messages from reach).
3. **Wholesale model replacement.** Every refresh does
   `set_chats/set_messages(ModelRc::new(VecModel))`, forcing
   delegate teardown/rebuild and losing scroll/animation state.
   Keep persistent `VecModel`s in `AppState` and diff/patch rows
   (Slint models notify per-row). Same for contacts/groups.
4. **Refresh cascade.** `refresh_chats` also refreshes stories,
   node pill, folders and contacts; `refresh_messages` also
   pinned/scheduled/live-locations/disappearing.
   ~~A typing frame therefore repaints far more than the typing
   row~~ — **fixed 2026-12-19**: typing frames patch only the
   header line (change-only) and that chat's list row in place
   (`patch_chat_typing_row`, rows now carry the conversation
   id); repeat frames with the same name/action repaint
   nothing, and one expiry thread per session replaces one
   thread per frame. Remaining: split the other event kinds
   (message arrival, presence) into targeted refreshes too.
5. **Startup is fully synchronous before first paint.**
   `startup_with_key` (store open, identity, node bind, prekeys,
   books) then `init_app` (QR encode, sticker hydration, picker
   decode, chats+messages+groups refresh, session establishment
   per known peer) all run before `app.run()`. Defer picker/
   sticker/emoji models to first open, establish sessions after
   first paint, and show the chat list from the store before
   node bind completes.
6. **Node task polls at 50 ms** (`timeout(50ms, next_frame)`) —
   20 wakeups/s forever, each draining channels. Move request/
   mDNS/timer work onto `select!` arms so idle is truly idle;
   call-preview/timer pushes already self-throttle to 1–2 Hz.
7. ~~**Release profile favours size over speed**~~ — **fixed
   2026-12-19**: `opt-level = 2` (fat LTO, codegen-units=1,
   strip kept). Proxy bench (rustc 1.100.1, interleaved rounds,
   hash/sort/format mix): sort median 62.4 ms at `"z"` vs
   13.5 ms at `2` (~4.6×; generic list-building code is what
   `"z"` punishes), hash ~5% faster, binary +2.8% (316,248 →
   325,080 B). VM CPU noise makes totals indicative only;
   real APK delta is the next manual CI release's number.
   Dev profile is opt-0 + full debug — never judge smoothness
   from a debug build.
8. ~~**Tokio runtime** default worker count (= cores)~~ —
   **fixed 2026-12-19**: `build_runtime()` in aether-app caps
   workers at cores clamped to 2..=4, blocking pool 512 → 16
   (only media mic/track loops use `spawn_blocking`), threads
   named `aether-worker`; test `runtime_workers_are_capped`
   asserts `metrics().num_workers()`. `features=["full"]`
   kept: `cargo tree -e features -i tokio` shows fs/process/
   signal etc. already unified in by dependencies, so
   trimming our list would not shrink the binary.
9. ~~**Search decrypts matches fully**~~ — **fixed
   2026-12-19**: word index v2 carries the conversation id,
   `search_conversation_ids` answers chat-list search with
   zero bodies decrypted, batch fetch in one transaction,
   paged list collects only the page, substring search
   streams — and since the trigram follow-up, a 3+
   character substring needle intersects the keyed
   trigram index and decrypts only verified candidates.
   See `search-index-performance.md`.

## Already good

- Gallery thumbnails decode on a worker thread, newest-first,
  capped, painted in place (`media_gallery_app.rs`).
- Video-note thumbnails cached by media id; call preview and
  timers throttled with change-only UI pushes.
- Store indexes (`msg_by_conv`, word, trigram, media) avoid table scans;
  battery schedule gates DHT/heartbeat/dial/bulk work.
- Send path runs on worker threads; UI thread only refreshes.

## Verification limit

Compile/test not locally proven in this slice (parallel-agent
build-lock contention + disk quota, per build-cache strategy:
manual CI build is the verdict). `rustfmt --edition 2024` clean on
touched hunks (store.rs fully clean; 5 pre-existing fmt diffs
from parallel slices remain elsewhere in lib.rs). Device scroll/startup proof is the owner's
phone test — especially a chat with many photos and a long
history, which is exactly what fixes 1–2 target.
