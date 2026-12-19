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
   pinned/scheduled/live-locations/disappearing. A typing frame
   therefore repaints far more than the typing row. Split into
   targeted refreshes per event kind.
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
7. **Release profile favours size over speed** (`opt-level="z"`,
   fat LTO, codegen-units=1). For Signal-like smoothness
   `opt-level=2` is the usual compromise; measure APK delta
   before switching. Dev profile is opt-0 + full debug, so
   local runs feel far slower than release — never judge
   smoothness from a debug build.
8. **Tokio runtime** is `new_multi_thread` with default worker
   count (= cores) plus `features=["full"]`; on an 8-core phone
   that is 8 mostly-idle threads/stacks. Cap workers (2–4) for
   memory/battery; audit `full` features per crate.
9. **Search decrypts matches fully** (`search_messages` fetches
   every matching record; `search_messages_paged` scans all
   bodies). Cap chat-list search to conversation ids via the
   word index without fetching bodies.

## Already good

- Gallery thumbnails decode on a worker thread, newest-first,
  capped, painted in place (`media_gallery_app.rs`).
- Video-note thumbnails cached by media id; call preview and
  timers throttled with change-only UI pushes.
- Store indexes (`msg_by_conv`, word, media) avoid table scans;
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
