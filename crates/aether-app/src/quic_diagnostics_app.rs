//! QUIC BBR3 diagnostics UI wiring.
//!
//! The transport already runs BBR3 (see
//! `aether_p2p::transport`); this module surfaces what the
//! controller actually reports — selected-path RTT,
//! congestion window, bottleneck-bandwidth estimate, pacing
//! rate, MTU, packet loss — in the connection constellation
//! overlay. Figures come from the node task's snapshot
//! (`AppState::quic_diagnostics`); when no pooled connection
//! is live the text says so instead of showing invented
//! zeroes.

use aether_p2p::QuicDiagnostics;
use slint::SharedString;

use crate::{AppState, AppWindow, is_bn};

/// Human byte size, binary units, one decimal past KiB.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut divisor = 1_u64;
    let mut unit = 0;
    while unit < UNITS.len() - 1 && bytes / divisor >= 1024 {
        divisor *= 1024;
        unit += 1;
    }
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let value = bytes as f64 / divisor as f64;
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Human bit rate, decimal units (network convention).
fn human_bps(bps: u64) -> String {
    const UNITS: [&str; 4] = ["bps", "Kbps", "Mbps", "Gbps"];
    let mut divisor = 1_u64;
    let mut unit = 0;
    while unit < UNITS.len() - 1 && bps / divisor >= 1000 {
        divisor *= 1000;
        unit += 1;
    }
    #[expect(clippy::cast_precision_loss)] // display geometry, precision loss immaterial
    let value = bps as f64 / divisor as f64;
    if unit == 0 {
        format!("{bps} bps")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Multi-line diagnostics text (EN or BN). Every figure is
/// from the snapshot; missing figures are omitted, never
/// shown as zero.
pub(crate) fn summary(bn: bool, diag: Option<&QuicDiagnostics>) -> String {
    let Some(diag) = diag else {
        return if bn {
            "BBR3 চালু আছে। নোড এখনো কোনো সংযোগের হিসাব দেয়নি।".to_string()
        } else {
            "BBR3 is on. The node has not reported any connection yet.".to_string()
        };
    };
    if !diag.has_live_path() {
        return if bn {
            format!(
                "BBR3 চালু আছে। এখন কোনো লাইভ পুল করা সংযোগ নেই (ইনবাউন্ড {}, ডায়াল চলছে {}) — প্রথম বার্তা/ফাইল গেলেই RTT, উইন্ডো আর ব্যান্ডউইডথের আসল হিসাব এখানে দেখা যাবে।",
                diag.inbound_connections, diag.dials_in_flight
            )
        } else {
            format!(
                "BBR3 is on. No live pooled connection right now ({} inbound, {} dialling) — real RTT, window and bandwidth figures appear here after the first message or file.",
                diag.inbound_connections, diag.dials_in_flight
            )
        };
    }
    let mut lines = Vec::new();
    if bn {
        lines.push(format!(
            "পথ: {}টি নির্বাচিত ({} সরাসরি, {} রিলে) · পুলে {} · ইনবাউন্ড {}",
            diag.selected_paths,
            diag.direct_paths,
            diag.relay_paths,
            diag.pooled_connections,
            diag.inbound_connections
        ));
    } else {
        lines.push(format!(
            "Paths: {} selected ({} direct, {} relay) · {} pooled · {} inbound",
            diag.selected_paths,
            diag.direct_paths,
            diag.relay_paths,
            diag.pooled_connections,
            diag.inbound_connections
        ));
    }
    if let (Some(best), Some(worst)) = (diag.best_rtt_ms, diag.worst_rtt_ms) {
        let mtu = diag
            .min_mtu
            .map_or_else(String::new, |mtu| format!(" · MTU ≥ {mtu}"));
        if bn {
            lines.push(format!("RTT {best}–{worst} ms{mtu}"));
        } else {
            lines.push(format!("RTT {best}–{worst} ms{mtu}"));
        }
    }
    let mut bbr = Vec::new();
    if let Some(bw) = diag.max_bandwidth_bps {
        bbr.push(if bn {
            format!("ব্যান্ডউইডথ সর্বোচ্চ {}", human_bps(bw))
        } else {
            format!("bandwidth up to {}", human_bps(bw))
        });
    }
    if let Some(pacing) = diag.total_pacing_bps {
        bbr.push(if bn {
            format!("পেসিং {}", human_bps(pacing))
        } else {
            format!("pacing {}", human_bps(pacing))
        });
    }
    bbr.push(if bn {
        format!("উইন্ডো {}", human_bytes(diag.total_cwnd_bytes))
    } else {
        format!("window {}", human_bytes(diag.total_cwnd_bytes))
    });
    lines.push(format!("BBR3: {}", bbr.join(" · ")));
    let loss = diag.loss_permille().map_or_else(String::new, |permille| {
        format!(" ({}.{}%)", permille / 10, permille % 10)
    });
    if bn {
        lines.push(format!(
            "পাঠানো {} প্যাকেট ({}) · হারানো {}{} · কনজেশন ইভেন্ট {}",
            diag.sent_packets,
            human_bytes(diag.sent_bytes),
            diag.lost_packets,
            loss,
            diag.congestion_events
        ));
    } else {
        lines.push(format!(
            "Sent {} packets ({}) · lost {}{} · {} congestion events",
            diag.sent_packets,
            human_bytes(diag.sent_bytes),
            diag.lost_packets,
            loss,
            diag.congestion_events
        ));
    }
    lines.join("\n")
}

/// Repaint the diagnostics section from the node task's
/// latest snapshot. Called from the node-pill refresh, so
/// it stays as fresh as the rest of the overlay.
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let snapshot = state
        .quic_diagnostics
        .lock()
        .map_or(None, |guard| guard.clone());
    app.set_quic_diagnostics_summary(SharedString::from(summary(is_bn(state), snapshot.as_ref())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_snapshot_and_no_live_path_are_honest() {
        assert!(summary(false, None).contains("BBR3 is on"));
        assert!(summary(true, None).contains("BBR3"));
        let idle = QuicDiagnostics {
            inbound_connections: 2,
            ..QuicDiagnostics::default()
        };
        let text = summary(false, Some(&idle));
        assert!(text.contains("No live pooled connection"), "{text}");
        assert!(text.contains("2 inbound"), "{text}");
        assert!(!text.contains("RTT"), "no invented RTT: {text}");
    }

    #[test]
    fn live_summary_shows_real_figures_en_bn() {
        let diag = QuicDiagnostics {
            pooled_connections: 3,
            inbound_connections: 1,
            dials_in_flight: 0,
            selected_paths: 3,
            direct_paths: 2,
            relay_paths: 1,
            best_rtt_ms: Some(18),
            worst_rtt_ms: Some(240),
            total_cwnd_bytes: 512 * 1024,
            max_bandwidth_bps: Some(42_000_000),
            total_pacing_bps: Some(38_500_000),
            min_mtu: Some(1280),
            sent_packets: 10_000,
            lost_packets: 25,
            sent_bytes: 12 * 1024 * 1024,
            lost_bytes: 30_000,
            congestion_events: 4,
        };
        let en = summary(false, Some(&diag));
        assert!(en.contains("3 selected (2 direct, 1 relay)"), "{en}");
        assert!(en.contains("RTT 18–240 ms"), "{en}");
        assert!(en.contains("42.0 Mbps"), "{en}");
        assert!(en.contains("512.0 KiB"), "{en}");
        assert!(en.contains("lost 25 (0.2%)"), "{en}");
        let bn = summary(true, Some(&diag));
        assert!(bn.contains("নির্বাচিত"), "{bn}");
        assert!(bn.contains("42.0 Mbps"), "{bn}");
    }

    #[test]
    fn human_units_scale() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(1_048_576), "1.0 MiB");
        assert_eq!(human_bps(500), "500 bps");
        assert_eq!(human_bps(999), "999 bps");
        assert_eq!(human_bps(1000), "1.0 Kbps");
        assert_eq!(human_bps(1_500_000), "1.5 Mbps");
    }
}
