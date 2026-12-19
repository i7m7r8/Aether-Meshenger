//! Connection constellation (UI innovation): the node pill opens
//! a star map of peers really seen on the nearby network around
//! your own node. Every real LAN sighting is plotted — there is
//! no plotted-count cap; positions come from a golden-angle
//! spiral ([`plot_position`]) that packs any number of stars
//! into the map without a fixed slot table. DHT peers have no
//! known position, so none is invented for them — the summary
//! says so honestly.

/// Golden angle in radians: successive stars land at
/// maximally-separated angles, so the spiral fills the disc
/// evenly at any count.
const GOLDEN_ANGLE: f32 = 2.399_963_2;

/// Plot position of star `index` among `count`, as fractions
/// of the map's width/height (0.0..=1.0, centre 0.5/0.5).
/// Radius grows with the square root of the index share, so
/// stars cover the disc at uniform density however many
/// there are; the outermost ring stays inside the map.
#[must_use]
pub(crate) fn plot_position(index: usize, count: usize) -> (f32, f32) {
    if count == 0 {
        return (0.5, 0.5);
    }
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let share = (index as f32 + 0.5) / count as f32;
    // 0.42 of the half-map: stars (44px) stay inside the
    // 300px-tall map even on the outer ring.
    let radius = 0.42 * share.sqrt();
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let angle = index as f32 * GOLDEN_ANGLE - std::f32::consts::FRAC_PI_2;
    (0.5 + radius * angle.cos(), 0.5 + radius * angle.sin())
}

/// Accessible one-line summary (also the screen-reader text for
/// the whole map): node state + real nearby count. Every
/// nearby peer is plotted, so there is no overflow to report.
pub(crate) fn summary(bn: bool, node_state: &str, lan_count: usize) -> String {
    let state = match (bn, node_state) {
        (true, "ready") => "নোড প্রস্তুত, সার্ভার ছাড়াই সংযুক্ত",
        (false, "ready") => "Node ready, connected with no server",
        (true, "searching") => "পিয়ার খুঁজছে",
        (false, "searching") => "Finding peers",
        (true, _) => "অফলাইন, শুধু লোকাল",
        (false, _) => "Offline, local only",
    };
    let nearby = if bn {
        format!("কাছে {lan_count}টি পিয়ার দেখা গেছে")
    } else if lan_count == 1 {
        "1 nearby peer seen".to_string()
    } else {
        format!("{lan_count} nearby peers seen")
    };
    format!("{state}. {nearby}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_honest_about_counts() {
        assert_eq!(
            summary(false, "ready", 1),
            "Node ready, connected with no server. 1 nearby peer seen."
        );
        assert!(summary(false, "off", 0).contains("0 nearby peers seen"));
        // Far past the old 8-star cap: all counted, no
        // "not plotted" overflow.
        let many = summary(false, "searching", 500);
        assert!(many.contains("500 nearby peers seen"));
        assert!(!many.contains("not plotted"));
        assert!(summary(true, "ready", 2).contains("কাছে 2টি"));
        assert!(summary(true, "off", 900).contains("কাছে 900টি"));
    }

    #[test]
    fn every_peer_plots_inside_the_map_at_any_count() {
        for count in [1usize, 8, 9, 64, 1000] {
            for index in 0..count {
                let (x, y) = plot_position(index, count);
                assert!(
                    (0.0..=1.0).contains(&x),
                    "x={x} index={index} count={count}"
                );
                assert!(
                    (0.0..=1.0).contains(&y),
                    "y={y} index={index} count={count}"
                );
            }
        }
        // Distinct stars get distinct positions.
        let positions: Vec<(f32, f32)> = (0..64).map(|i| plot_position(i, 64)).collect();
        for (i, a) in positions.iter().enumerate() {
            for b in &positions[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(plot_position(0, 0), (0.5, 0.5));
    }
}
