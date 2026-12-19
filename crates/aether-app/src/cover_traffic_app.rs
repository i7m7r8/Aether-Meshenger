//! Cover-traffic app wiring (innovation beyond Signal):
//! opt-in decoy frames fill silence gaps so a network
//! observer sees a steadier cadence instead of exact
//! activity timing. Core scheduler + honest limits live in
//! `aether_messaging::cover`.
//!
//! The decoy rides the ordinary ratchet `SendCustom` path to
//! one randomly chosen reachable direct contact (never a
//! blocked peer, never a group/channel), so on the wire it is
//! the same size bucket as a typing/receipt frame. The
//! receiver drops it silently in `handle_custom_frame`.

use std::sync::Mutex;

use aether_messaging::cover::{
    COVER_DECOY_KIND, CoverGates, CoverLevel, CoverScheduler, decoy_payload_json,
};
use uuid::Uuid;

use crate::{AppState, NodeRequest, is_blocked, now_millis};

/// Process-wide scheduler; level mirrors
/// `ExtraSettings::cover_traffic` and is re-synced each tick
/// so a Settings change applies without restart.
static SCHEDULER: Mutex<Option<CoverScheduler>> = Mutex::new(None);

fn os_random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    // Same SysRng path as the crypto crate (rand 0.10).
    use rand::TryRng as _;
    let _ = rand::rngs::SysRng.try_fill_bytes(&mut bytes);
    bytes
}

/// Node-housekeeping tick: send one decoy when the scheduler
/// says the silence gap is due and the environment gates
/// (metered / battery / live call) are clear.
pub(crate) fn tick(state: &std::sync::Arc<AppState>) {
    let level = state
        .extra_settings
        .lock()
        .map_or(CoverLevel::Off, |guard| {
            CoverLevel::from_code(guard.cover_traffic)
        });
    if level == CoverLevel::Off {
        return;
    }
    let facts = crate::android::call_platform_facts();
    let gates = CoverGates {
        metered: facts.metered,
        battery_constrained: facts.power_saver
            || (facts.battery_percent.is_some_and(|pct| pct <= 20) && !facts.charging),
        in_call: state.call.lock().is_ok_and(|guard| guard.is_some()),
    };
    let now = now_millis();
    let due = {
        let Ok(mut slot) = SCHEDULER.lock() else {
            return;
        };
        let scheduler = slot.get_or_insert_with(|| {
            let seed = u64::from_le_bytes(os_random::<8>());
            CoverScheduler::new(level, seed, now)
        });
        if scheduler.level() != level {
            scheduler.set_level(level, now);
        }
        scheduler.due(now, gates)
    };
    if !due {
        return;
    }
    // One reachable direct contact, chosen at random so the
    // decoy destination is not a fixed fingerprint. Blocked
    // peers and conversations without a known address are
    // never used; with no candidate the decoy is simply
    // skipped (the scheduler already counted it, so there
    // is no retry storm).
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    let mut candidates: Vec<(Uuid, iroh::EndpointAddr)> = Vec::new();
    for conversation in conversations {
        if conversation.kind != "direct" {
            continue;
        }
        let Some(peer_id) = conversation
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
        else {
            continue;
        };
        if is_blocked(state, peer_id) {
            continue;
        }
        let (Ok(conversation_id), Some(addr)) =
            (Uuid::parse_str(&conversation.id), state.peer_addr(peer_id))
        else {
            continue;
        };
        candidates.push((conversation_id, addr));
    }
    if candidates.is_empty() {
        return;
    }
    let pick = usize::from(os_random::<1>()[0]) % candidates.len();
    let (conversation_id, addr) = candidates.swap_remove(pick);
    let frame = aether_messaging::envelope::CustomFrame {
        kind: COVER_DECOY_KIND.to_string(),
        payload_json: decoy_payload_json(&os_random::<48>()),
    };
    let _ = state.node_tx.try_send(NodeRequest::SendCustom {
        addr,
        conversation_id,
        frame,
    });
}

/// Record real outbound activity so cover only fills true
/// silence. Called from the message-send paths.
pub(crate) fn note_real_traffic() {
    if let Ok(mut slot) = SCHEDULER.lock() {
        if let Some(scheduler) = slot.as_mut() {
            scheduler.note_real_traffic(now_millis());
        }
    }
}
