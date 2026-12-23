//! Instant first paint: cached chat list (startup performance).
//!
//! Cold start used to paint only a "Starting…" shell until the
//! whole startup finished — encrypted store open, identity, the
//! P2P node bind (STUN probe alone can take ~1.5 s on mobile
//! data), every book load, then `init_app`. The user stared at
//! an empty list the whole time even though the chats were
//! already on disk.
//!
//! Now every plain (unfiltered, unsearched) chat-list refresh
//! snapshots the rows it just painted into the encrypted store
//! (`app_state` key `chat_list_cache_v1`, AEAD under the store
//! key like every other app-state blob — no plaintext residue).
//! On the next launch the startup worker opens the store first,
//! paints the cached rows + theme + display name immediately,
//! and only then binds the node and runs the full init, which
//! replaces the cached model with the live one. Cached rows are
//! a paint hint only: presence/typing are never cached (the UI
//! must not fake "online" from a stale snapshot), callbacks are
//! not wired yet so taps during the brief window are no-ops,
//! and a passphrase-locked store paints nothing until unlock
//! (the cache is inside the encrypted store by design).

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use slint::{ModelRc, SharedString, VecModel};

use crate::{AppWindow, ChatItem};

/// `app_state` key for the cached chat-list snapshot.
const CACHE_KEY: &str = "chat_list_cache_v1";

/// One cached chat row: exactly the fields the list paints,
/// minus presence/typing (never cached — see module docs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools)] // serde mirror of the painted chat row; schema is persisted
struct CachedChat {
    id: String,
    name: String,
    last_message: String,
    time: String,
    unread: i32,
    unread_text: String,
    initial: String,
    avatar_index: i32,
    verified: bool,
    archived: bool,
    muted: bool,
    mute_label: String,
    reminder_label: String,
    pinned: bool,
    section: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ChatListCache {
    chats: Vec<CachedChat>,
    total_unread: i32,
}

/// Last snapshot written (or read) this process, so a refresh
/// that paints identical rows does not pay a redb write + fsync.
/// `None` until the first persist/load of the launch.
static LAST_SNAPSHOT: Mutex<Option<ChatListCache>> = Mutex::new(None);

fn snapshot_of(items: &[ChatItem], total_unread: i32) -> ChatListCache {
    ChatListCache {
        chats: items
            .iter()
            .map(|item| CachedChat {
                id: item.id.to_string(),
                name: item.name.to_string(),
                last_message: item.last_message.to_string(),
                time: item.time.to_string(),
                unread: item.unread,
                unread_text: item.unread_text.to_string(),
                initial: item.initial.to_string(),
                avatar_index: item.avatar_index,
                verified: item.verified,
                archived: item.archived,
                muted: item.muted,
                mute_label: item.mute_label.to_string(),
                reminder_label: item.reminder_label.to_string(),
                pinned: item.pinned,
                section: item.section.to_string(),
            })
            .collect(),
        total_unread,
    }
}

fn items_of(cache: &ChatListCache) -> Vec<ChatItem> {
    cache
        .chats
        .iter()
        .map(|chat| ChatItem {
            id: SharedString::from(chat.id.as_str()),
            name: SharedString::from(chat.name.as_str()),
            last_message: SharedString::from(chat.last_message.as_str()),
            time: SharedString::from(chat.time.as_str()),
            unread: chat.unread,
            unread_text: SharedString::from(chat.unread_text.as_str()),
            initial: SharedString::from(chat.initial.as_str()),
            // Presence/typing are live-only: a cached row must
            // never claim the peer is online or typing.
            online: false,
            presence_known: false,
            presence_label: SharedString::default(),
            presence_state: SharedString::default(),
            typing: false,
            typing_text: SharedString::default(),
            // slice11: cached paint shows last message;
            // live refresh replaces with draft/failed.
            preview_kind: SharedString::from(if chat.last_message.is_empty() {
                "empty"
            } else {
                "message"
            }),
            draft_text: SharedString::default(),
            avatar_index: chat.avatar_index,
            verified: chat.verified,
            archived: chat.archived,
            muted: chat.muted,
            mute_label: SharedString::from(chat.mute_label.as_str()),
            reminder_label: SharedString::from(chat.reminder_label.as_str()),
            pinned: chat.pinned,
            section: SharedString::from(chat.section.as_str()),
            trust_label: SharedString::default(), // slice4: live-only, refreshed on init
        })
        .collect()
}

/// Snapshot the rows a plain chat-list refresh just painted.
/// Writes only when the snapshot changed (in-memory compare,
/// seeded from the stored value on first use so a no-change
/// launch does not rewrite it either). Best-effort: a failed
/// write only costs the next launch its instant paint.
pub(crate) fn persist(store: &aether_store::Store, items: &[ChatItem], total_unread: i32) {
    let snapshot = snapshot_of(items, total_unread);
    let Ok(mut last) = LAST_SNAPSHOT.lock() else {
        return;
    };
    if last.is_none() {
        *last = store
            .get_app_state::<ChatListCache>(CACHE_KEY)
            .ok()
            .flatten();
    }
    if last.as_ref() == Some(&snapshot) {
        return;
    }
    if store.put_app_state(CACHE_KEY, &snapshot).is_ok() {
        *last = Some(snapshot);
    }
}

/// Everything the first frame needs from the store, read on
/// the startup worker thread. ANR slice A: the paint closure
/// used to do these encrypted-store reads (settings + cache
/// decrypt/parse) on the UI thread, and never set
/// `chats-loaded`, so the shell kept showing "Loading
/// chats…" over the cached rows for the whole init — the
/// exact frozen frame an ANR report captures. Loading is
/// worker work; painting is property writes only.
pub(crate) struct CachedPaint {
    theme_dark: Option<bool>,
    display_name: Option<String>,
    cache: Option<ChatListCache>,
}

/// Read the cached first frame from the store. Call on the
/// startup worker, never the UI thread.
pub(crate) fn load_cached(store: &aether_store::Store) -> CachedPaint {
    let settings = store.settings().ok();
    let cache = store
        .get_app_state::<ChatListCache>(CACHE_KEY)
        .ok()
        .flatten();
    if let Some(cache) = &cache
        && let Ok(mut last) = LAST_SNAPSHOT.lock()
    {
        *last = Some(cache.clone());
    }
    CachedPaint {
        // white-default: explicit dark only; first frame white.
        theme_dark: settings
            .as_ref()
            .map(aether_store::SettingsRecord::theme_dark),
        display_name: settings.map(|s| s.display_name),
        cache,
    }
}

/// Paint the cached chat list (plus theme + display name, so
/// the first frame already looks like the user's app) before
/// the node bind / full init. Returns whether a cache existed.
/// The live `refresh_chats` in `init_app` replaces this model
/// wholesale, so a stale row can never outlive startup.
/// UI thread only, and no store I/O here (see [`load_cached`]).
pub(crate) fn paint_cached(app: &AppWindow, paint: &CachedPaint) -> bool {
    if let Some(theme_dark) = paint.theme_dark {
        app.set_theme_dark(theme_dark);
        crate::apply_theme_system_bars(theme_dark);
    }
    if let Some(display_name) = &paint.display_name {
        app.set_display_name(SharedString::from(display_name.as_str()));
    }
    let Some(cache) = &paint.cache else {
        return false;
    };
    app.set_total_unread(cache.total_unread);
    app.set_chats(ModelRc::new(VecModel::from(items_of(cache))));
    // The cached rows ARE the chat list until live refresh
    // replaces them: without this the "Loading chats…"
    // shell stayed up over real chats until init finished.
    app.set_chats_loaded(true);
    // Chats are on screen; the busy shell has done its job.
    // Status still says Starting… until init replaces it.
    app.set_busy_text(SharedString::default());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, unread: i32) -> ChatItem {
        ChatItem {
            id: SharedString::from("00000000-0000-0000-0000-000000000001"),
            name: SharedString::from(name),
            last_message: SharedString::from("hello"),
            time: SharedString::from("09:37"),
            unread,
            unread_text: SharedString::from(unread.to_string()),
            initial: SharedString::from("M"),
            online: true,
            presence_known: true,
            presence_label: SharedString::from("Online"),
            presence_state: SharedString::from("online"),
            typing: true,
            typing_text: SharedString::default(),
            preview_kind: SharedString::from("typing"), // slice11
            draft_text: SharedString::default(),        // slice11
            avatar_index: 3,
            verified: true,
            archived: false,
            muted: false,
            mute_label: SharedString::default(),
            reminder_label: SharedString::default(),
            pinned: true,
            section: SharedString::from("pinned"),
            trust_label: SharedString::default(), // slice4
        }
    }

    #[test]
    fn cache_round_trip_never_fakes_presence_or_typing() {
        let cache = snapshot_of(&[row("mmm", 2)], 2);
        let json = serde_json::to_string(&cache).unwrap();
        let back: ChatListCache = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cache);
        let items = items_of(&back);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name.as_str(), "mmm");
        assert_eq!(items[0].unread, 2);
        assert!(items[0].pinned);
        // Live-only fields come back off, whatever was painted.
        assert!(!items[0].online);
        assert!(!items[0].presence_known);
        assert_eq!(items[0].presence_state.as_str(), "");
        assert!(!items[0].typing);
    }

    // ANR slice A replay: the first frame's store reads
    // happen in `load_cached` (worker), so `paint_cached`
    // needs no store at all; a persisted snapshot loads
    // back whole, and an empty store loads as no cache
    // (the loading shell then honestly stays up).
    #[test]
    fn load_cached_reads_persisted_snapshot_off_the_ui_thread() {
        let dir = tempfile::tempdir().unwrap();
        let store = aether_store::Store::open(
            dir.path().join("aether.redb"),
            zeroize::Zeroizing::new([9u8; 32]),
        )
        .unwrap();
        assert!(load_cached(&store).cache.is_none());
        persist(&store, &[row("anr-slice-a", 3)], 3);
        let paint = load_cached(&store);
        let cache = paint.cache.expect("persisted cache must load");
        assert_eq!(cache.total_unread, 3);
        assert_eq!(cache.chats.len(), 1);
        assert_eq!(cache.chats[0].name, "anr-slice-a");
    }
}
