//! Connection constellation (UI innovation): the node pill opens
//! a star map centred on your own node, with the online relay
//! map below it. Online DHT peers have no known position, so
//! none is invented for them — the summary says so honestly.
//! There is no LAN discovery and no nearby-peer plotting.

/// Accessible one-line summary (also the screen-reader text for
/// the whole map): node state only, no invented peer positions.
pub(crate) fn summary(bn: bool, node_state: &str) -> String {
    let state = match (bn, node_state) {
        (true, "ready") => "নোড প্রস্তুত, সার্ভার ছাড়াই অনলাইন DHT-তে সংযুক্ত",
        (false, "ready") => "Node ready, connected to the online DHT with no server",
        (true, "searching") => "অনলাইন পিয়ার খুঁজছে",
        (false, "searching") => "Finding online peers",
        (true, _) => "অফলাইন",
        (false, _) => "Offline",
    };
    format!("{state}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_honest() {
        assert_eq!(
            summary(false, "ready"),
            "Node ready, connected to the online DHT with no server."
        );
        assert!(summary(false, "off").contains("Offline"));
        assert!(summary(true, "ready").contains("নোড প্রস্তুত"));
    }
}
