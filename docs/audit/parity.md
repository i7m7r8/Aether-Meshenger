# Aether-Meshenger pure-Rust rewrite — feature parity audit

Base: `~/workspace/aether-rust` (yzchat Slint rewrite copy; crates were
being renamed `yzchat-*` → `aether-*` in parallel during this audit —
paths below use the new names; module/file names unchanged).
Audited: `aether-messaging` (21 modules), `aether-media`, `aether-app`
(lib.rs ~17.1k lines + `ui/app.slint` ~4.2k), `aether-push`,
`aether-store`, plus `aether-p2p` where the target needs it.
Shared tree was NOT edited. Patches are in `parity/patches/`.

**Reading the verdicts:** DONE = wire + store + app/UI wiring present in
code. It does **not** mean two-phone device-proven — the Slint rewrite
is still device-unproven for calls/DHT/push, and every DONE row still
needs Imran's two-phone test on the rebranded build before anyone
calls it fixed. PARTIAL = real code, named gap. MISSING = no code.

## Checklist

| # | Target | Verdict | Evidence / gap |
|---|--------|---------|----------------|
| 1 | Contact request → accept enough (no double verify) | **MISSING** (invite-add only) | No `ContactRequest`/pending-contact state anywhere. `add_contact` (app lib.rs:11471) parses invite/QR, stores contact + conversation, immediately `establish_peer_session`. Adding is unilateral: peer never sees request/accept/decline, no notification, no "request → accept is enough" flow. Needs: `CustomFrame` kinds `contact_request/accept/decline` (envelope.rs:121 passthrough exists), pending state in store, accept = create contact+conversation+handshake, decline/block. Safety-number verify stays optional (already: `verified:false`). |
| 2 | Messaging (1:1 text/media/file/voice, online-only) | DONE | `types.rs` MessageKind text/image/video/voice/video-note/file/gif/sticker; ratchet envelope; `queue.rs` OnlineRetryQueue (120 s in-session window, then failed — no offline queue/mailbox/custody, owner directive 2026-12-19, see `online-only.md`); `transfer.rs` chunked media; session send/handle_frame. |
| 3 | Edit / delete | PARTIAL | DONE core: `edit.rs`/`delete.rs` ratchet frames, sender-only enforced both sides, tombstone kind `deleted`, edited marker, app wiring `send_message_edit/delete`. Gaps vs Aether-Kotlin: **no 24h edit window** (unlimited edit), **no delete-for-me** distinct from delete-for-everyone (only tombstone + whole-chat/contact delete). |
| 4 | Typing indicator | DONE | `TypingIndicator` envelope, `send_typing_via_node`, app record/TTL 6s, settings toggle with reciprocity. Group: fan-out to every other member (one queued node request, 2s/recipient), per-(conversation,peer) entries so several members typing at once all show ("Alice and Bob are typing…", capped, EN/BN) in header + group chat-list row; member-only acceptance, channels/saved excluded, cleared on sender message / chat switch. |
| 5 | Reply / forward / pin | DONE | `reply_to` + quote UI; `forward.rs` ForwardInfo "Forwarded from", media_id reuse (duration/pack_id not stored — documented); `pins.rs` PinStateFrame broadcast, last-writer-wins. |
| 6 | Reactions | DONE | ReactionFrame, pending-reaction retry queue w/ backoff + honest permanent-fail, custom emoji sets (store). |
| 7 | Polls | DONE | `polls.rs` create/vote/close frames, single+multi choice, vote-change replaces ballot, creator-only close, 2–10 options. No anonymous/quiz mode (not in target). |
| 8 | Scheduled messages | DONE | `schedule.rs` + ScheduledMessageRecord + app due-driver; media kinds supported in record. |
| 9 | Drafts | DONE | `drafts.rs` per-conversation, encrypted store, app save-on-type/restore-on-open. |
| 10 | Folders | DONE | `folders.rs` label model, rename/delete/move, app tabs. One folder per chat (Telegram allows multi-rule folders — not required). |
| 11 | Archive | DONE | `archived` flag, list_archived, app unarchives on new message. |
| 12 | Mute | PARTIAL | `muted: bool` on conversation + UI. No mute durations (1h/8h/forever), no `muted_until`. Call mute is separate and done. |
| 13 | Search | DONE | `store.search_messages(_paged)` body search + app search UI; plus `aether-p2p/search.rs` find-peer-by-endpoint-id over DHT. No in-chat search highlight/jump verified. |
| 14 | Saved Messages | DONE | `saved.rs` self-chat, ensure/send/list, forward-to-saved works via normal forward. |
| 15 | Disappearing messages | DONE | `disappearing.rs` presets 5s–7d, per-conversation timer, expiry on message; app sweep actually deletes via `store.delete_message` every 5s (module doc saying "deletion not yet performed" is stale). Timer-change system message / peer sync of timer not verified. |
| 16 | Block | DONE | `ContactRecord.blocked`, app `set_contact_blocked/is_blocked`, blocked frames dropped. Report-spam: n/a serverless. |
| 17 | Stickers (+GIF) | DONE | `aether-media/stickers.rs` packs (bundled 8 PNG + import manifest), `gifs.rs`, send paths, picker UI. No animated-sticker (TGS/WebM) support found. |
| 18 | Groups + admin | DONE (≤200) | `group.rs` shared key, rotate-on-membership-change, batched key distribution, `PRACTICAL_MEMBER_CAP=200` with honest doc; `roles.rs` owner/admin/member, promote/demote/transfer/remove rules; app create/add/remove/role wiring. **Not unlimited** — serverless fan-out is O(n) per message/rekey; UI must show the 200 cap, never claim unlimited. |
| 19 | Channels (all types) | PARTIAL → patch | DONE: private broadcast channel = group+`is_channel`, admin-only post enforced sender+receiver side, convert group↔channel, roles. MISSING: public channels, join-by-link/QR, subscriber-initiated subscribe/unsubscribe/leave, join approval, comments toggle, view counts, DHT discovery record. → `patches/channels_v2.rs`. Cap = 200 subscribers, same honesty rule. |
| 20 | Seen times — message + media | PARTIAL → patch | Receipts exist (delivered/read status, `Receipt.created_millis` sent) but time is **discarded**: `mark_status` stores status string only; `MessageRecord` has no delivered/read millis, no per-member seen-by, media kinds get no seen time, UI shows ticks only. → `patches/seen_times.rs`. |
| 21 | Presence (online / last-seen) | PARTIAL | Only mDNS LAN presence rail + `PeerInfo.last_seen_millis` (discovery.rs:159, LAN only) + own "Online — direct P2P" status text. No presence frame to contacts, no last-seen shown in chat header, no privacy toggle (nobody/contacts). Needs `CustomFrame` kind `presence` heartbeat (throttled, e.g. 60s + on foreground/background) + store field + header UI. |
| 22 | Audio / video / screen-share calls (1:1) | DONE in code, device-unproven | `aether-media` WebRTC (webrtc 0.21), Opus, VP8 (desktop pure-Rust; Android MediaCodec), camera2/AAudio, `capture.rs` xcap desktop + MediaProjection Android (ScreenCaptureActivity.java), call state machine, TURN/STUN opt-in config, foreground CallService. Known honest gap already in UI: some devices audio-only video-send. |
| 23 | Group call | **MISSING** (honest placeholder) | UI literally says "Group calls are 1:1 for now — calls the first member" (app.slint:1306, lib.rs:12619). No multi-party mesh/SFU. Honest limit to ship: full-mesh WebRTC, tested cap ~4 video / ~8 audio (each peer uploads n−1 streams; phone uplink/CPU bound), **never "unlimited"**. Needs: per-peer PeerConnection map (reuse 1:1 pipeline), group-call signaling frames (invite/join/leave over group fan-out), grid UI. Largest single build item after VPN. |
| 24 | Mesh VPN | **MISSING** → patch | Zero code: no VpnService, no BIND_VPN_SERVICE, no TUN, no routes. → `patches/mesh_vpn.rs` (virtual-IP 100.64/10 routing, encapsulation, anti-spoof) + Java/manifest glue spec in its header. |
| 25 | QR add | DONE | `invite_qr.rs` generate (qrcode+png), `qr_scan.rs` rqrr decode + camera scan loop, invite v2 with fingerprint + push endpoint. (Channel QR = reuse with channels_v2 link.) |
| 26 | Delta update | PARTIAL | Client implemented in `aether-push/src/update.rs`: GitHub Releases latest check (403/429 = stop), `aether-update.json` validation (app id, monotonic versionCode, tag-pinned https URLs), delta only on exact base SHA-256 + versionCode, `AEDLT001` apply, size + SHA-256 + signing-certificate-set verification fail-closed, full-download fallback, atomic write. Remaining glue (app layer): Settings/UI wiring, installed-APK path + certs from PackageManager, REQUEST_INSTALL_PACKAGES + user-confirmed install intent. Device-unproven. |
| 27 | EN + BN | **MISSING** (EN only) | No i18n: no locale field in SettingsRecord, all Slint strings hard-coded English, no BN strings anywhere. Needs: `language` setting + string table (Slint properties bound from Rust, or `@tr()` with .po — Slint i18n), BN translation of ~237-string scale (Kotlin app already has EN+BN strings to port from), BN digit/date formatting for seen times. |
| 28 | Light + dark | DONE | SettingsRecord theme dark(default)/light + accent, `wire_theme_settings` persists immediately, Slint theme properties. |
| + | Push (supporting) | PARTIAL | UnifiedPush is the supported path and needs no FCM dependency (registration, wake ping with RFC 8030 TTL/Urgency, https-or-loopback endpoint validation, outcome-aware wake throttle, atomic state file, receiver Java). FCM sender-side code remains but receiving needs the Firebase SDK (`FCM_GAP` documented honestly); killed-app wake depends on a UnifiedPush distributor/foreground service. VAPID-requiring distributors still cannot register. |

## Score

DONE 17 · PARTIAL 7 (edit/delete, mute, channels, seen, presence, delta
update, push) · MISSING 4 (contact-request flow, group call, mesh VPN,
BN). One former row was removed by owner directive and is not a
feature, toggle, or roadmap item. The Telegram-feature core (messaging round of 2026-12-02)
is genuinely in code with tests — this is not a prototype shell. The
missing set is exactly the Aether-Kotlin differentiators + i18n.

## Patches delivered (`parity/patches/`, std-only, `rustc --test` green)

| File | Tests | Integrates as |
|------|-------|---------------|
| `mesh_vpn.rs` | 3/3 | new `aether-vpn` crate or messaging module + `MeshVpnService.java` + manifest service + TUN fd JNI + `Node::send_to` loop (spec in file header; exclude own app from VPN or P2P loops into TUN) |
| `channels_v2.rs` | 3/3 | `aether-messaging/src/channels_v2.rs`: public/private, join link/QR + secret rotation, approval, leave, comments, deduped views, signed DHT descriptor; key distribution reuses existing group path |
| `seen_times.rs` | 3/3 | `aether-messaging/src/seen.rs`: per-peer delivered/read times for text+media, group seen-by, clock-skew clamp, summary strings; 4 wiring hooks in header |
| `delta_update.rs` | 2/2 | Superseded by the real client in `aether-push/src/update.rs` (see row 26); the app-layer decision core in `aether-app/src/update.rs` should be replaced by calls into it |

All four are decision/state cores with no external crates so they
compile today; each header lists the exact glue (serde derives,
store fields, Java/manifest, UI) — none of them fakes the platform
part. Nothing here is device-proven until built into the APK and
tested on two phones.

## Recommended build order

1. **Seen times + presence + contact-request** — small, all ride the
   existing `CustomFrame`/receipt paths; biggest daily-use parity.
2. **BN i18n** — port Kotlin EN/BN strings; mechanical, high visibility.
3. **Channels v2** — patch above + join UI; reuses group key fan-out.
4. **Delta update** — client done; app-layer install-intent glue +
   device test remain.
5. **Group call (mesh, capped 4 video/8 audio, labelled honestly)** —
   biggest media work; reuse 1:1 pipeline per peer.
6. **Mesh VPN** — patch + VpnService; test TUN loop exclusion first.

Honest-limit copy that must ship with these: groups/channels ≤200,
group call capped (not unlimited), public channel = DHT record +
link (no server directory/history guarantee), VPN = peer mesh not
internet-exit (exit node opt-in only), view counts self-reported.
