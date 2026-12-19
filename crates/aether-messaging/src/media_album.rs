//! Media album grouping: several media messages sent as
//! one album (multi-pick with per-item captions).
//!
//! Each album item still travels as its own sealed media
//! transfer (live header, DHT mailbox header and group
//! manifest all carry the same optional [`AlbumRef`]), so
//! delivery, chunking, view-once, disappearing expiry and
//! per-item captions keep their existing semantics and an
//! older build simply receives the items as separate
//! media messages. The reference only groups them: a
//! shared album id plus this item's position. Item count
//! is unlimited — `total` is a `u32` label, never a cap
//! the sender enforces.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Position of one media message inside its album.
/// `index` is zero-based; `total` is the album size the
/// sender committed to when sending started, so a partial
/// failure retry keeps the original numbering even if an
/// unsent item is removed from the sheet afterwards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlbumRef {
    /// Shared album id (UUID string).
    pub album_id: String,
    /// Zero-based position inside the album.
    pub index: u32,
    /// Total items in the album (at least 2).
    pub total: u32,
}

impl AlbumRef {
    /// Build the reference for item `index` of `total`, or
    /// `None` when there is no album to name (a single
    /// pick, or an out-of-range position). Callers send a
    /// lone file exactly as before, with no album field.
    #[must_use]
    pub fn for_item(album_id: Uuid, index: usize, total: usize) -> Option<Self> {
        if total < 2 || index >= total {
            return None;
        }
        Some(Self {
            album_id: album_id.to_string(),
            index: u32::try_from(index).ok()?,
            total: u32::try_from(total).ok()?,
        })
    }

    /// Shape validation for a received reference: a
    /// parseable album id and a position inside a real
    /// album. A forged reference can only mislabel its own
    /// message's album position, but it is still refused
    /// rather than painted.
    ///
    /// # Errors
    /// Human-readable refusal reason.
    pub fn validate(&self) -> Result<(), String> {
        if Uuid::parse_str(&self.album_id).is_err() {
            return Err("album id is not a uuid".to_string());
        }
        if self.total < 2 {
            return Err("album total below 2".to_string());
        }
        if self.index >= self.total {
            return Err("album index out of range".to_string());
        }
        Ok(())
    }

    /// Whether this reference is well-formed (see
    /// [`AlbumRef::validate`]).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_pick_has_no_album_ref() {
        let id = Uuid::now_v7();
        assert_eq!(AlbumRef::for_item(id, 0, 1), None);
        assert_eq!(AlbumRef::for_item(id, 0, 0), None);
        assert_eq!(AlbumRef::for_item(id, 2, 2), None);
        let album = AlbumRef::for_item(id, 1, 3).expect("album ref");
        assert_eq!(album.index, 1);
        assert_eq!(album.total, 3);
        assert!(album.is_valid());
    }

    #[test]
    fn forged_refs_are_refused() {
        let id = Uuid::now_v7().to_string();
        for album in [
            AlbumRef {
                album_id: "not-a-uuid".to_string(),
                index: 0,
                total: 2,
            },
            AlbumRef {
                album_id: id.clone(),
                index: 0,
                total: 1,
            },
            AlbumRef {
                album_id: id.clone(),
                index: 2,
                total: 2,
            },
            AlbumRef {
                album_id: id,
                index: u32::MAX,
                total: u32::MAX,
            },
        ] {
            assert!(album.validate().is_err(), "{album:?}");
        }
    }

    #[test]
    fn album_ref_wire_round_trip_and_legacy_absence() {
        let album = AlbumRef::for_item(Uuid::now_v7(), 4, 9).expect("album ref");
        let json = serde_json::to_string(&album).expect("serialise");
        let back: AlbumRef = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, album);
        // A header from an older build has no album field;
        // the `#[serde(default)]` on the carrier fields is
        // what makes it parse as `None` (covered at the
        // header level), and a present-but-null field too.
        let none: Option<AlbumRef> = serde_json::from_str("null").expect("null parses");
        assert_eq!(none, None);
    }
}
