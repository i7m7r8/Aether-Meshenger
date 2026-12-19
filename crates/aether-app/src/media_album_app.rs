//! Album membership book: which media messages belong to
//! a multi-pick album, and at what position.
//!
//! The wire reference (`aether_messaging::media_album`)
//! rides the sealed media header / mailbox header / group
//! manifest; this book is the local record of it, keyed by
//! message id (== transfer id on both sides), in the
//! encrypted `app_state` table like the other small books
//! (search history, emoji recents). It drives the
//! "Album 2/5" row label and lets queued resends and DHT
//! deposits rebuild the same reference from the stored
//! record, so an album item never loses its grouping on
//! retry. Entries are tiny and uncapped; a deleted
//! message's entry is inert (no row renders it).

use std::collections::HashMap;

use aether_messaging::media_album::AlbumRef;

use crate::{AppState, tr};

const BOOK_KEY: &str = "media_album_book_v1";

type AlbumBook = HashMap<String, AlbumRef>;

fn load(state: &AppState) -> AlbumBook {
    state
        .store
        .get_app_state::<AlbumBook>(BOOK_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Record `message_id` as an album item. A malformed
/// reference is dropped, never stored or painted.
pub(crate) fn record(state: &AppState, message_id: &str, album: &AlbumRef) {
    if !album.is_valid() {
        return;
    }
    let mut book = load(state);
    if book.get(message_id) == Some(album) {
        return;
    }
    book.insert(message_id.to_string(), album.clone());
    let _ = state.store.put_app_state(BOOK_KEY, &book);
}

/// The album reference stored for one message, if any.
pub(crate) fn lookup(state: &AppState, message_id: &str) -> Option<AlbumRef> {
    load(state).remove(message_id)
}

/// Localised album position label for a message row
/// ("Album 2/5" / "অ্যালবাম 2/5"), empty when the message
/// is not an album item.
pub(crate) fn label_for(state: &AppState, message_id: &str) -> String {
    lookup(state, message_id).map_or_else(String::new, |album| {
        format!(
            "{} {}/{}",
            tr(state, "Album", "অ্যালবাম"),
            album.index + 1,
            album.total
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn book_round_trips_through_json() {
        let album = AlbumRef::for_item(uuid::Uuid::now_v7(), 1, 4).expect("album ref");
        let mut book = AlbumBook::new();
        book.insert("msg-1".to_string(), album.clone());
        let json = serde_json::to_string(&book).expect("serialise");
        let back: AlbumBook = serde_json::from_str(&json).expect("parse");
        assert_eq!(back.get("msg-1"), Some(&album));
        // A book written before albums existed is simply
        // absent; an empty object parses as no albums.
        let empty: AlbumBook = serde_json::from_str("{}").expect("empty parses");
        assert!(empty.is_empty());
    }
}
