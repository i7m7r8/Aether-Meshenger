//! Connection constellation: the node pill opens a live map
//! of this device's place among the public Nostr WSS relays
//! that carry rendezvous traffic — one dot per configured
//! relay with measured pool health (connected, answered,
//! failures, last answer), and accepted contacts whose
//! presence heartbeat says online/away. Plot position is
//! schematic (ring = relay health class, angle = spread),
//! never geographic; every plotted dot is a real configured
//! relay or contact, and a relay that has not answered is
//! labelled as such, never healthy. There is no DHT,
//! bootstrap-router or routing-node layer any more: relays
//! are the whole transport, so they are the whole map.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_p2p::RelayHealthSnapshot;
use slint::{ModelRc, SharedString, VecModel, Weak};

use crate::{
    AppState, AppWindow, ConstellationNodeItem, avatar_index, avatar_initial, contact_presence,
    display_name_for, is_bn, peer_is_accepted_contact, rendezvous_app,
};

/// Accessible one-line summary (also the screen-reader text
/// for the whole map).
pub(crate) fn summary(bn: bool, node_state: &str) -> String {
    let state = match (bn, node_state) {
        (true, "ready") => "নোড প্রস্তুত, পাবলিক Nostr রিলে দিয়ে সংযুক্ত, কোনো Aether সার্ভার নেই",
        (false, "ready") => "Node ready, connected via public Nostr relays, no Aether server",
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Short human "x ago" for a unix-seconds timestamp.
fn ago(bn: bool, then_secs: u64, now: u64) -> String {
    let secs = now.saturating_sub(then_secs);
    match (bn, secs) {
        (true, 0..=4) => "এইমাত্র".to_string(),
        (false, 0..=4) => "just now".to_string(),
        (true, 5..=59) => format!("{secs} সেকেন্ড আগে"),
        (false, 5..=59) => format!("{secs}s ago"),
        (true, 60..=3599) => format!("{} মিনিট আগে", secs / 60),
        (false, 60..=3599) => format!("{}m ago", secs / 60),
        (true, _) => format!("{} ঘণ্টা আগে", secs / 3600),
        (false, _) => format!("{}h ago", secs / 3600),
    }
}

/// Whether this relay has ever actually answered (accepted
/// an event or completed a query), as opposed to merely
/// holding an open socket.
fn answered(health: &RelayHealthSnapshot) -> bool {
    health.ok_count > 0 || health.eose_count > 0
}

/// Detail line + healthy flag for one relay, from measured
/// pool counters only. Unknown/unanswered is never healthy.
fn relay_detail(bn: bool, health: &RelayHealthSnapshot, now: u64) -> (String, bool) {
    if health.connected && answered(health) {
        return (
            if bn {
                format!(
                    "সংযুক্ত · উত্তর দিয়েছে · {}টি query শেষ · {}টি ইভেন্ট গৃহীত",
                    health.eose_count, health.ok_count
                )
            } else {
                format!(
                    "connected · answered · {} queries done · {} events accepted",
                    health.eose_count, health.ok_count
                )
            },
            true,
        );
    }
    if health.connected {
        return (
            if bn {
                "সংযুক্ত · প্রথম উত্তরের অপেক্ষায়".to_string()
            } else {
                "connected · waiting for first answer".to_string()
            },
            false,
        );
    }
    if health.last_success_secs > 0 {
        let when = ago(bn, health.last_success_secs, now);
        return (
            if bn {
                format!(
                    "সংযোগ বিচ্ছিন্ন · শেষ উত্তর {when} · {}টি ব্যর্থতা",
                    health.failures
                )
            } else {
                format!(
                    "disconnected · last answered {when} · {} failures",
                    health.failures
                )
            },
            false,
        );
    }
    if health.failures > 0 {
        return (
            if bn {
                format!("সাড়া দিচ্ছে না · {}টি ব্যর্থতা", health.failures)
            } else {
                format!("not answering · {} failures", health.failures)
            },
            false,
        );
    }
    (
        if bn {
            "এখনো সংযুক্ত হয়নি".to_string()
        } else {
            "not connected yet".to_string()
        },
        false,
    )
}

/// Plot ring for a relay: answered relays sit on the middle
/// ring, connected-but-unanswered between, the rest on the
/// outer ring. One dot per relay; it moves inward as its
/// measured health improves.
fn relay_ring(health: &RelayHealthSnapshot) -> f64 {
    if health.connected && answered(health) {
        0.74
    } else if health.connected {
        0.88
    } else {
        1.0
    }
}

/// Display label: relay host without the scheme.
fn relay_label(url: &str) -> &str {
    url.strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or(url)
        .trim_end_matches('/')
}

/// Relay rows + summary: the configured public Nostr relays
/// with their measured health from the shared pool. No pool
/// (relay discovery off) means no relay rows at all — never a
/// static default list dressed up as live state.
fn refresh_relays(
    app: &AppWindow,
    state: &AppState,
    bn: bool,
    now: u64,
    items: &mut Vec<ConstellationNodeItem>,
) {
    let health = rendezvous_app::dht_client(state).map(|client| client.pool().health());
    match &health {
        Some(relays) if !relays.is_empty() => {
            let connected = relays.iter().filter(|relay| relay.connected).count();
            let answering = relays.iter().filter(|relay| answered(relay)).count();
            for (index, entry) in relays.iter().enumerate() {
                #[expect(clippy::cast_precision_loss)] // <= 16 relays
                let angle = (index as f64) * std::f64::consts::TAU / (relays.len() as f64)
                    - std::f64::consts::FRAC_PI_2;
                let (x, y) = plot(relay_ring(entry), angle);
                let (detail, healthy) = relay_detail(bn, entry, now);
                items.push(ConstellationNodeItem {
                    label: SharedString::from(relay_label(&entry.url)),
                    detail: SharedString::from(detail),
                    initial: SharedString::from("R"),
                    avatar_index: 0,
                    kind: SharedString::from("relay"),
                    healthy,
                    x,
                    y,
                });
            }
            app.set_constellation_relays_summary(SharedString::from(if bn {
                format!(
                    "Nostr রিলে: {connected}/{} সংযুক্ত · {answering}টি উত্তর দিয়েছে",
                    relays.len()
                )
            } else {
                format!(
                    "Nostr relays: {connected}/{} connected · {answering} answered",
                    relays.len()
                )
            }));
        }
        Some(_) => {
            app.set_constellation_relays_summary(SharedString::from(if bn {
                "Nostr রিলে: কোনো রিলে কনফিগার করা নেই"
            } else {
                "Nostr relays: none configured"
            }));
        }
        None => {
            app.set_constellation_relays_summary(SharedString::from(if bn {
                "Nostr রিলে: রিলে আবিষ্কার বন্ধ"
            } else {
                "Nostr relays: relay discovery is off"
            }));
        }
    }
}

/// Contact rows + summary: accepted contacts with a live
/// presence heartbeat (online, or away), on the inner ring.
/// No heartbeat = not plotted.
fn refresh_contacts(
    app: &AppWindow,
    state: &AppState,
    bn: bool,
    items: &mut Vec<ConstellationNodeItem>,
) {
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
}

/// Repaint relay health and online contacts from the live
/// relay pool. Synchronous and cheap (counter snapshot);
/// warming the connections runs only on open
/// ([`refresh_routing`]).
pub(crate) fn refresh(app: &AppWindow, state: &AppState) {
    let bn = is_bn(state);
    let now = now_secs();
    let mut items: Vec<ConstellationNodeItem> = Vec::new();
    refresh_relays(app, state, bn, now, &mut items);
    refresh_contacts(app, state, bn, &mut items);
    app.set_constellation_nodes(ModelRc::new(VecModel::from(items)));
}

/// Warm the relay pool on constellation open (a real query
/// connects lazily and moves the health counters), then
/// repaint with the measured result. Name retained for the
/// existing open-overlay wiring; there is no routing table
/// to fetch any more. Never per frame: the 2 s visible-only
/// refresh repaints counters without new network work.
pub(crate) fn refresh_routing(weak: Weak<AppWindow>, state: &Arc<AppState>) {
    let state = state.clone();
    let spawn_state = state.clone();
    spawn_state.runtime.spawn(async move {
        let Some(client) = rendezvous_app::dht_client(&state) else {
            return;
        };
        client.warm_routing(std::time::Duration::from_secs(6)).await;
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

    fn relay() -> RelayHealthSnapshot {
        RelayHealthSnapshot {
            url: "wss://relay.example.com".to_string(),
            connected: false,
            ok_count: 0,
            eose_count: 0,
            failures: 0,
            last_success_secs: 0,
        }
    }

    #[test]
    fn summary_is_honest() {
        assert_eq!(
            summary(false, "ready"),
            "Node ready, connected via public Nostr relays, no Aether server."
        );
        assert!(summary(false, "off").contains("Offline"));
        assert!(summary(true, "ready").contains("নোড প্রস্তুত"));
        assert!(!summary(false, "ready").contains("DHT"));
    }

    #[test]
    fn relay_detail_never_fakes_health() {
        let (detail, healthy) = relay_detail(false, &relay(), 1_000);
        assert!(detail.contains("not connected yet"));
        assert!(!healthy);

        let failing = RelayHealthSnapshot {
            failures: 3,
            ..relay()
        };
        let (detail, healthy) = relay_detail(false, &failing, 1_000);
        assert!(detail.contains("not answering"));
        assert!(!healthy);

        // Open socket alone is not an answer.
        let connected = RelayHealthSnapshot {
            connected: true,
            ..relay()
        };
        let (detail, healthy) = relay_detail(false, &connected, 1_000);
        assert!(detail.contains("waiting for first answer"));
        assert!(!healthy);

        let answering = RelayHealthSnapshot {
            connected: true,
            eose_count: 2,
            ok_count: 1,
            last_success_secs: 990,
            ..relay()
        };
        let (detail, healthy) = relay_detail(false, &answering, 1_000);
        assert!(detail.contains("answered"));
        assert!(healthy);
        assert!(relay_ring(&answering) < relay_ring(&relay()));

        let dropped = RelayHealthSnapshot {
            failures: 1,
            last_success_secs: 940,
            ..relay()
        };
        let (detail, healthy) = relay_detail(false, &dropped, 1_000);
        assert!(detail.contains("last answered 1m ago"));
        assert!(!healthy);
    }

    #[test]
    fn relay_label_strips_scheme() {
        assert_eq!(relay_label("wss://relay.damus.io"), "relay.damus.io");
        assert_eq!(relay_label("wss://nos.lol/"), "nos.lol");
    }

    #[test]
    fn plot_stays_inside_box() {
        for ring in [0.0, 0.52, 0.74, 0.88, 1.0] {
            for step in 0..16 {
                let (x, y) = plot(ring, f64::from(step) * 0.4);
                assert!((0.0..=1.0).contains(&x));
                assert!((0.0..=1.0).contains(&y));
            }
        }
    }
}
