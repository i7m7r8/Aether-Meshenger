//! Connection constellation: the node pill opens a live map
//! of this device's place in the public BitTorrent mainline
//! DHT — the nine FOSS bootstrap routers with measured KRPC
//! health, the closest secure routing nodes the running
//! `mainline` client actually reports, and accepted contacts
//! whose presence heartbeat says online/away. Plot position
//! is schematic (ring = node class / XOR distance, angle =
//! spread), never geographic; every plotted dot is a real
//! measured node or contact, and unknown health is labelled
//! unknown, never healthy.

use std::sync::{Arc, Mutex};

use aether_p2p::{BootstrapNodeHealth, DhtRoutingSnapshot};
use slint::{ModelRc, SharedString, VecModel, Weak};

use crate::{
    AppState, AppWindow, ConstellationNodeItem, avatar_index, avatar_initial, contact_presence,
    display_name_for, is_bn, peer_is_accepted_contact, rendezvous_app,
};

/// Last routing snapshot fetched on constellation open.
/// Kept so the node-pill refresh can repaint without running
/// a `find_node` query per heartbeat.
static ROUTING: Mutex<Option<DhtRoutingSnapshot>> = Mutex::new(None);

/// Accessible one-line summary (also the screen-reader text
/// for the whole map).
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

/// Schematic plot position: `ring` 0 (centre) .. 1 (rim),
/// `angle` radians. Fractions of the plot box.
fn plot(ring: f64, angle: f64) -> (f32, f32) {
    #[expect(clippy::cast_possible_truncation)] // plot fractions
    (
        (0.5 + 0.44 * ring * angle.cos()) as f32,
        (0.5 + 0.44 * ring * angle.sin()) as f32,
    )
}

fn bootstrap_detail(bn: bool, health: &BootstrapNodeHealth) -> (String, bool) {
    if health.probes == 0 {
        return (
            if bn {
                "এখনো probe হয়নি".to_string()
            } else {
                "not probed yet".to_string()
            },
            false,
        );
    }
    if health.consecutive_failures == 0 && health.successes > 0 {
        let rtt = health
            .last_rtt_millis
            .map_or_else(|| "?".to_string(), |ms| ms.to_string());
        return (
            if bn {
                format!(
                    "সাড়া দিচ্ছে · {rtt} ms · {}/{} probe",
                    health.successes, health.probes
                )
            } else {
                format!(
                    "answering · {rtt} ms · {}/{} probes",
                    health.successes, health.probes
                )
            },
            true,
        );
    }
    (
        if bn {
            format!(
                "সাড়া দিচ্ছে না · টানা {} ব্যর্থ · {}/{} probe",
                health.consecutive_failures, health.successes, health.probes
            )
        } else {
            format!(
                "not answering · {} failures in a row · {}/{} probes",
                health.consecutive_failures, health.successes, health.probes
            )
        },
        false,
    )
}

/// Repaint bootstrap health, cached routing nodes and online
/// contacts. Synchronous and cheap; the routing fetch itself
/// runs only on open ([`refresh_routing`]).
#[expect(clippy::too_many_lines)] // bootstrap, routing and contacts paint in one pass
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let bn = is_bn(state);
    let mut items: Vec<ConstellationNodeItem> = Vec::new();

    // Outer ring: the nine public FOSS bootstrap routers.
    let health = aether_p2p::bootstrap_health();
    let answering = health
        .iter()
        .filter(|h| h.successes > 0 && h.consecutive_failures == 0)
        .count();
    let probed = health.iter().filter(|h| h.probes > 0).count();
    for (index, entry) in health.iter().enumerate() {
        #[expect(clippy::cast_precision_loss)] // nine routers
        let angle = (index as f64) * std::f64::consts::TAU / (health.len() as f64)
            - std::f64::consts::FRAC_PI_2;
        let (x, y) = plot(1.0, angle);
        let (detail, healthy) = bootstrap_detail(bn, entry);
        items.push(ConstellationNodeItem {
            label: SharedString::from(entry.node),
            detail: SharedString::from(detail),
            initial: SharedString::from("B"),
            avatar_index: 0,
            kind: SharedString::from("bootstrap"),
            healthy,
            x,
            y,
        });
    }
    app.set_constellation_bootstrap_summary(SharedString::from(if bn {
        format!(
            "পাবলিক বুটস্ট্র্যাপ রাউটার: {answering}/{} সাড়া দিচ্ছে, {probed}টি probe হয়েছে",
            health.len()
        )
    } else {
        format!(
            "Public bootstrap routers: {answering}/{} answering, {probed} probed",
            health.len()
        )
    }));

    // Middle rings: closest secure routing nodes from the
    // last live snapshot; radius follows XOR distance.
    let routing = ROUTING.lock().ok().and_then(|guard| guard.clone());
    if let Some(snapshot) = &routing {
        for (index, node) in snapshot.nodes.iter().enumerate() {
            // Golden-angle spread: deterministic, no overlap
            // clumps; radius is the real XOR distance.
            #[expect(clippy::cast_precision_loss)] // <= 20 nodes
            let angle = (index as f64) * 2.399_963;
            let ring = 0.35 + (f64::from(node.xor_distance) / 160.0) * 0.45;
            let (x, y) = plot(ring, angle);
            items.push(ConstellationNodeItem {
                label: SharedString::from(format!(
                    "{}… · {}",
                    &node.id_hex[..8.min(node.id_hex.len())],
                    node.address
                )),
                detail: SharedString::from(if bn {
                    format!(
                        "রাউটিং নোড · XOR দূরত্ব {}{}",
                        node.xor_distance,
                        if node.stale {
                            " · পুরনো"
                        } else {
                            ""
                        }
                    )
                } else {
                    format!(
                        "routing node · XOR distance {}{}",
                        node.xor_distance,
                        if node.stale { " · stale" } else { "" }
                    )
                }),
                initial: SharedString::from("D"),
                avatar_index: 0,
                kind: SharedString::from("routing"),
                healthy: !node.stale,
                x,
                y,
            });
        }
        let public = snapshot
            .public_address
            .map_or_else(|| "—".to_string(), |addr| addr.to_string());
        app.set_constellation_dht_summary(SharedString::from(if bn {
            format!(
                "মেইনলাইন DHT: প্রায় {} নোড · কাছের রাউটিং নোড {}টি · পাবলিক ঠিকানা {public}{}",
                snapshot.dht_size_estimate,
                snapshot.nodes.len(),
                if snapshot.firewalled {
                    " · ফায়ারওয়ালের পেছনে"
                } else {
                    ""
                }
            )
        } else {
            format!(
                "Mainline DHT: ~{} nodes · {} closest routing nodes · public address {public}{}",
                snapshot.dht_size_estimate,
                snapshot.nodes.len(),
                if snapshot.firewalled {
                    " · behind firewall/NAT"
                } else {
                    ""
                }
            )
        }));
    } else {
        app.set_constellation_dht_summary(SharedString::from(if bn {
            "মেইনলাইন DHT রাউটিং নোড পড়া হচ্ছে…"
        } else {
            "Reading mainline DHT routing nodes…"
        }));
    }

    // Inner ring: accepted contacts with a live presence
    // heartbeat (online, or away). No heartbeat = not plotted.
    let contacts = state.store.list_contacts().unwrap_or_default();
    let mut online: Vec<(String, String, bool)> = Vec::new();
    for contact in &contacts {
        if contact.peer_id == state.local_peer_id
            || !peer_is_accepted_contact(state, &contact.peer_id)
        {
            continue;
        }
        // Online/away only: a last-seen contact is not
        // plotted as if present.
        let (is_online, label) = match contact_presence::readiness_presence(state, &contact.peer_id)
        {
            crate::call_readiness_app::PeerPresence::Online => {
                (true, if bn { "অনলাইন" } else { "online" })
            }
            crate::call_readiness_app::PeerPresence::Away => {
                (false, if bn { "দূরে" } else { "away" })
            }
            crate::call_readiness_app::PeerPresence::LastSeen
            | crate::call_readiness_app::PeerPresence::Unknown => continue,
        };
        online.push((contact.peer_id.clone(), label.to_string(), is_online));
    }
    let online_count = online.iter().filter(|(_, _, is_online)| *is_online).count();
    for (index, (peer_id, label, is_online)) in online.iter().enumerate() {
        #[expect(clippy::cast_precision_loss)] // contact count
        let angle = if online.len() <= 1 {
            -std::f64::consts::FRAC_PI_2
        } else {
            (index as f64) * std::f64::consts::TAU / (online.len() as f64)
                - std::f64::consts::FRAC_PI_2
        };
        let (x, y) = plot(0.52, angle);
        let name = display_name_for(state, peer_id);
        items.push(ConstellationNodeItem {
            initial: SharedString::from(avatar_initial(&name)),
            avatar_index: avatar_index(peer_id),
            label: SharedString::from(name),
            detail: SharedString::from(label.clone()),
            kind: SharedString::from("contact"),
            healthy: *is_online,
            x,
            y,
        });
    }
    app.set_constellation_contacts_summary(SharedString::from(if bn {
        format!("অনলাইন কন্টাক্ট: {online_count}জন")
    } else {
        format!("Contacts online: {online_count}")
    }));

    app.set_constellation_nodes(ModelRc::new(VecModel::from(items)));
}

/// Fetch a fresh routing snapshot from the running DHT
/// client (real `find_node` query) and repaint. Called when
/// the constellation opens; never per frame.
pub(crate) fn refresh_routing(weak: Weak<AppWindow>, state: &Arc<AppState>) {
    let state = state.clone();
    let spawn_state = state.clone();
    spawn_state.runtime.spawn(async move {
        let Some(dht) = rendezvous_app::dht_client(&state) else {
            return;
        };
        let snapshot = dht
            .routing_snapshot(std::time::Duration::from_secs(6))
            .await;
        if let Ok(mut guard) = ROUTING.lock() {
            *guard = Some(snapshot);
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                refresh(&app, &state);
            }
        });
    });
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

    #[test]
    fn bootstrap_detail_never_fakes_health() {
        let unknown = BootstrapNodeHealth {
            node: "router.example:6881",
            probes: 0,
            successes: 0,
            failures: 0,
            consecutive_failures: 0,
            last_rtt_millis: None,
            last_success_millis: None,
            last_failure_millis: None,
        };
        let (detail, healthy) = bootstrap_detail(false, &unknown);
        assert!(detail.contains("not probed"));
        assert!(!healthy);
        let answering = BootstrapNodeHealth {
            probes: 3,
            successes: 3,
            last_rtt_millis: Some(42),
            ..unknown.clone()
        };
        let (detail, healthy) = bootstrap_detail(false, &answering);
        assert!(detail.contains("42 ms"));
        assert!(healthy);
    }

    #[test]
    fn plot_stays_inside_box() {
        for ring in [0.0, 0.52, 1.0] {
            for step in 0..16 {
                let (x, y) = plot(ring, f64::from(step) * 0.4);
                assert!((0.0..=1.0).contains(&x));
                assert!((0.0..=1.0).contains(&y));
            }
        }
    }
}
