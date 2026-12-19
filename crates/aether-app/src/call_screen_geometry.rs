//! Pure call-screen geometry: the local-camera tile size and
//! safe-area edge marking, kept free of Slint types so the
//! narrow-phone layout rules are unit-testable headlessly.
//!
//! The camera tile has a **stable size on narrow phones**
//! (64x84: a 64px tile over its label row). Safe-area insets
//! (notch, gesture bar) must never shrink it — the old code
//! subtracted the inset/margin from the tile itself and
//! produced 56x76 on narrow screens, so the tile visibly
//! changed size between devices. Insets only *mark* which
//! edges are unsafe; positioning clamps the tile inside the
//! safe area at its stable size.

#![allow(dead_code)]

/// Narrow-phone breakpoint, matching the Slint `is-narrow`
/// property (`self.width < 700px`).
pub const NARROW_BREAKPOINT: u32 = 700;

/// Stable camera-tile size on narrow phones: `(width, height)`.
pub const NARROW_CAMERA_TILE: (u32, u32) = (64, 84);

/// Camera-tile size on wide windows: `(width, height)`.
pub const WIDE_CAMERA_TILE: (u32, u32) = (80, 100);

/// Safe-area insets in pixels, one per edge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafeInsets {
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
}

/// Which tile edges fall inside an unsafe (inset) region.
/// Marking is informational for the caller (scrim / shift);
/// it never changes the tile size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)] // measured facts, each bool independent
pub struct UnsafeEdges {
    pub top: bool,
    pub right: bool,
    pub bottom: bool,
    pub left: bool,
}

/// A placed camera tile: stable size, clamped position, and
/// the edges that were unsafe before clamping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CameraTile {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub unsafe_edges: UnsafeEdges,
}

/// Camera-tile size for a viewport width. Narrow phones always
/// get the stable 64x84 tile, regardless of safe-area insets.
#[must_use]
pub fn camera_tile_size(viewport_width: u32) -> (u32, u32) {
    if viewport_width < NARROW_BREAKPOINT {
        NARROW_CAMERA_TILE
    } else {
        WIDE_CAMERA_TILE
    }
}

/// Place the camera tile at the requested top-left `(x, y)`
/// inside a `viewport_width`x`viewport_height` window with the
/// given safe-area insets.
///
/// The tile keeps its stable size: insets do not shrink it.
/// Edges that would land inside an inset region are marked in
/// [`CameraTile::unsafe_edges`], and the position is clamped
/// so the whole tile sits inside the safe area (or at the
/// safe-area origin when the safe area is smaller than the
/// tile, in which case the far edges stay marked unsafe).
#[must_use]
pub fn place_camera_tile(
    viewport_width: u32,
    viewport_height: u32,
    insets: SafeInsets,
    x: u32,
    y: u32,
) -> CameraTile {
    let (width, height) = camera_tile_size(viewport_width);
    let safe_left = insets.left;
    let safe_top = insets.top;
    let safe_right = viewport_width.saturating_sub(insets.right);
    let safe_bottom = viewport_height.saturating_sub(insets.bottom);

    let unsafe_edges = UnsafeEdges {
        left: x < safe_left,
        top: y < safe_top,
        right: x.saturating_add(width) > safe_right,
        bottom: y.saturating_add(height) > safe_bottom,
    };

    let max_x = safe_right.saturating_sub(width).max(safe_left);
    let max_y = safe_bottom.saturating_sub(height).max(safe_top);
    CameraTile {
        x: x.clamp(safe_left, max_x),
        y: y.clamp(safe_top, max_y),
        width,
        height,
        unsafe_edges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camera_tile_uses_stable_narrow_height_and_only_marks_unsafe_edges() {
        // Narrow phone (360x800) with a gesture-bar inset: the
        // tile requested at the bottom-right corner keeps its
        // stable 64x84 size — insets mark the unsafe edges,
        // they do not shrink the tile to 56x76.
        let insets = SafeInsets {
            top: 24,
            right: 0,
            bottom: 32,
            left: 0,
        };
        let tile = place_camera_tile(360, 800, insets, 360 - 64, 800 - 84);
        assert_eq!((tile.width, tile.height), (64, 84));
        assert!(tile.unsafe_edges.bottom);
        assert!(!tile.unsafe_edges.top);
        assert!(!tile.unsafe_edges.left);
        assert!(!tile.unsafe_edges.right);
        // Clamped inside the safe area at the stable size.
        assert_eq!(tile.y, 800 - 32 - 84);
        assert_eq!(tile.x, 360 - 64);

        // No insets: same stable narrow size, no unsafe edges.
        let tile = place_camera_tile(360, 800, SafeInsets::default(), 16, 16);
        assert_eq!((tile.width, tile.height), (64, 84));
        assert_eq!(tile.unsafe_edges, UnsafeEdges::default());
        assert_eq!((tile.x, tile.y), (16, 16));
    }

    #[test]
    fn camera_tile_wide_size_and_left_top_marking() {
        let insets = SafeInsets {
            top: 24,
            right: 0,
            bottom: 0,
            left: 48,
        };
        let tile = place_camera_tile(1100, 720, insets, 0, 0);
        assert_eq!((tile.width, tile.height), (80, 100));
        assert!(tile.unsafe_edges.left);
        assert!(tile.unsafe_edges.top);
        assert!(!tile.unsafe_edges.right);
        assert!(!tile.unsafe_edges.bottom);
        assert_eq!((tile.x, tile.y), (48, 24));
    }
}
