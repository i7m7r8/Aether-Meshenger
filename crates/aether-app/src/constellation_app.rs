//! Connection constellation (UI innovation): the node pill opens
//! a star map of peers really seen on the nearby network around
//! your own node. Only real LAN sightings are plotted (max
//! [`MAX_PLOTTED`]); DHT peers have no known position, so none is
//! invented for them — the summary says so honestly.

/// Stars the overlay can plot without overlap at 360px.
pub(crate) const MAX_PLOTTED: usize = 8;

/// Accessible one-line summary (also the screen-reader text for
/// the whole map): node state + real nearby count + overflow.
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
    let overflow = lan_count.saturating_sub(MAX_PLOTTED);
    if overflow == 0 {
        format!("{state}. {nearby}.")
    } else if bn {
        format!("{state}. {nearby}; মানচিত্রে প্রথম {MAX_PLOTTED}টি, আরও {overflow}টি আঁকা হয়নি।")
    } else {
        format!("{state}. {nearby}; first {MAX_PLOTTED} plotted, {overflow} more not plotted.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_honest_about_counts_and_overflow() {
        assert_eq!(
            summary(false, "ready", 1),
            "Node ready, connected with no server. 1 nearby peer seen."
        );
        assert!(summary(false, "off", 0).contains("0 nearby peers seen"));
        assert!(summary(false, "searching", 11).contains("3 more not plotted"));
        assert!(summary(true, "ready", 2).contains("কাছে 2টি"));
        assert!(summary(true, "off", 9).contains("আরও 1টি আঁকা হয়নি"));
    }
}
