//! Album membership book: which media messages belong to
//! a multi-pick album, and at what position.
//!
//! The wire reference (`aether_messaging::media_album`)
//! rides the sealed media header / mailbox header / group
//! manifest; this book is the local record of it, keyed by
//! message id (== transfer id on both sides), in the
//! encrypted `app_state` table like the other small books
//! (search history, emoji recents). It drives the
//! album photo grid (consecutive items collapse into
//! one bubble; a lone or ineligible item keeps its
//! "Album 2/5" row label) and lets queued resends and DHT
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

/// Grid columns for `present` album cells: two wide
/// columns up to four photos, three after that (the
/// Signal/Telegram album shape). Never a cap — a bigger
/// album just gets more rows.
pub(crate) fn grid_columns(present: usize) -> usize {
    if present <= 4 { 2 } else { 3 }
}

/// Length of the groupable album run starting at the
/// first item: consecutive eligible items carrying the
/// same album id + total, each at a distinct position.
/// `eligible` is the caller's per-item gate (photo kind,
/// not deleted, same sender, …); the first item must be
/// eligible and carry a reference, or the run is 0. A
/// duplicate position (forged or re-sent under a new
/// message id) ends the run rather than painting two
/// cells with one position.
pub(crate) fn run_length<'a>(
    items: impl IntoIterator<Item = (Option<&'a AlbumRef>, bool)>,
) -> usize {
    let mut album: Option<&AlbumRef> = None;
    let mut seen: Vec<u32> = Vec::new();
    let mut run = 0;
    for (reference, eligible) in items {
        let Some(reference) = reference.filter(|_| eligible) else {
            break;
        };
        match album {
            None => album = Some(reference),
            Some(first)
                if first.album_id != reference.album_id || first.total != reference.total =>
            {
                break;
            }
            Some(_) => {}
        }
        if seen.contains(&reference.index) {
            break;
        }
        seen.push(reference.index);
        run += 1;
    }
    run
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
        assert_eq!(empty, AlbumBook::new());
    }

    #[test]
    fn grid_columns_widen_then_add_rows() {
        assert_eq!(grid_columns(2), 2);
        assert_eq!(grid_columns(4), 2);
        assert_eq!(grid_columns(5), 3);
        assert_eq!(grid_columns(100), 3);
    }

    #[test]
    fn run_length_groups_only_one_album() {
        let id = uuid::Uuid::now_v7();
        let a0 = AlbumRef::for_item(id, 0, 3).expect("ref");
        let a1 = AlbumRef::for_item(id, 1, 3).expect("ref");
        let a1_dup = AlbumRef::for_item(id, 1, 3).expect("ref");
        let other = AlbumRef::for_item(uuid::Uuid::now_v7(), 2, 3).expect("ref");
        let items = [(Some(&a0), true), (Some(&a1), true), (Some(&other), true)];
        assert_eq!(run_length(items), 2);
        // Ineligible or unreferenced first item: no run.
        assert_eq!(run_length([(Some(&a0), false), (Some(&a1), true)]), 0);
        assert_eq!(run_length([(None, true), (Some(&a1), true)]), 0);
        // Duplicate position ends the run.
        assert_eq!(
            run_length([(Some(&a0), true), (Some(&a1), true), (Some(&a1_dup), true)]),
            2
        );
        // A gap in positions still groups (items in
        // flight); the label says how many arrived.
        let a2 = AlbumRef::for_item(id, 2, 3).expect("ref");
        assert_eq!(run_length([(Some(&a0), true), (Some(&a2), true)]), 2);
    }
}
