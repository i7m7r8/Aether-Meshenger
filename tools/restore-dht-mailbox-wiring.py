#!/usr/bin/env python3
"""Idempotently restore DHT mailbox wiring stripped by the
parallel online-only slice. Owner latest directive: public
DHT mailbox preserved, no server, no peer custody. See
docs/audit/dht-mailbox-guard.md. Safe to re-run; every patch
checks presence first. File bodies themselves restore from
~/workspace/aether-dht-guard/ + aether-media-mailbox-bundle/.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
changed = []


def patch(rel, pairs):
    p = ROOT / rel
    text = p.read_text()
    orig = text
    for anchor, insertion, marker in pairs:
        if marker in text:
            continue
        if anchor not in text:
            print(f"ANCHOR MISSING in {rel}: {anchor!r} (for {marker!r})")
            continue
        text = text.replace(anchor, insertion, 1)
    if text != orig:
        p.write_text(text)
        changed.append(rel)


# --- messaging module declarations ---
patch("crates/aether-messaging/src/lib.rs", [
    ("pub mod disappearing;\n",
     "pub mod dht_mailbox;\npub mod dht_seed_keeper;\n"
     "pub mod dht_storage_check;\npub mod disappearing;\n",
     "pub mod dht_mailbox;"),
    ("pub mod key_rotation;\n",
     "pub mod group_media_mailbox;\npub mod key_rotation;\n",
     "pub mod group_media_mailbox;"),
    ("pub mod stories;\n",
     "pub mod sos_mailbox;\npub mod stories;\n"
     "pub mod story_dht_mailbox;\n",
     "pub mod story_dht_mailbox;"),
])

# story test imports this helper across modules
patch("crates/aether-messaging/src/dht_mailbox.rs", [
    ("fn manifest_signing_seed(",
     "pub(crate) fn manifest_signing_seed(",
     "pub(crate) fn manifest_signing_seed("),
])

# --- capability advertisement ---
patch("crates/aether-messaging/src/capabilities.rs", [
    ('    "media_dht_mailbox",\n',
     '    "dht_mailbox",\n    "media_dht_mailbox",\n'
     '    "story_dht_mailbox",\n    "sos_dht_mailbox",\n'
     '    "group_media_dht_mailbox",\n',
     '"group_media_dht_mailbox"'),
])

# --- app module declarations ---
patch("crates/aether-app/src/lib.rs", [
    ("mod early_ice_app;\n",
     "mod dht_mailbox_app;\nmod dht_storage_health_app;\n"
     "mod early_ice_app;\n",
     "mod dht_mailbox_app;"),
    ("mod stories_app;\n",
     "mod stories_app;\nmod story_dht_app;\n",
     "mod story_dht_app;"),
    # node-loop polls, beside the group-media tick
    ("    // Group-media DHT mailbox: keeper",
     "    // Generic + story DHT mailbox: fetch deposits\n"
     "    // addressed to us (accepted-contact gate inside),\n"
     "    // keeper re-seeds our deposits before expiry.\n"
     "    dht_mailbox_app::poll(state).await;\n"
     "    story_dht_app::poll(state).await;\n"
     "    // Group-media DHT mailbox: keeper",
     "dht_mailbox_app::poll(state)"),
    # queued flush: no live address -> DHT deposit
    ("            // Media deposits the actual bytes streamed.\n"
     "            continue;",
     "            // Media deposits the actual bytes streamed.\n"
     "            dht_mailbox_app::publish_queued(state, &message, &peer_id).await;\n"
     "            continue;",
     "dht_mailbox_app::publish_queued(state, &message, &peer_id)"),
])

# --- SOS deposit for unreached circle members ---
patch("crates/aether-app/src/sos_app.rs", [
    ("    let members = with_circle(state, |circle| circle.members.clone());\n"
     "    let mut queued = 0_usize;",
     "    let members = with_circle(state, |circle| circle.members.clone());\n"
     "    let mut queued = 0_usize;\n"
     "    let mut unreached: Vec<String> = Vec::new();",
     "let mut unreached"),
    ("    // Own linked devices too: the alert must surface on",
     "    if !unreached.is_empty() {\n"
     "        // Expiry travels inside the signed frame payload\n"
     "        // (alert / location-update / cancel shapes);\n"
     "        // fall back to a short window when unparseable —\n"
     "        // deposit_sos itself refuses expired frames.\n"
     "        let expires_millis = serde_json::from_str::<serde_json::Value>(&frame.payload_json)\n"
     "            .ok()\n"
     "            .and_then(|v| {\n"
     "                v.get(\"expires_millis\")\n"
     "                    .or_else(|| v.get(\"alert_expires_millis\"))\n"
     "                    .and_then(serde_json::Value::as_u64)\n"
     "            })\n"
     "        .unwrap_or_else(|| now_millis().saturating_add(2 * 60 * 60 * 1_000));\n"
     "        crate::dht_mailbox_app::deposit_sos(state, frame, &unreached, expires_millis);\n"
     "    }\n"
     "    // Own linked devices too: the alert must surface on",
     "deposit_sos(state, frame, &unreached"),
])

# --- story deposits ---
patch("crates/aether-app/src/stories_app.rs", [
    ("        _ => None,\n    };\n    peers.len()",
     "        _ => None,\n    };\n"
     "    crate::story_dht_app::queue_story(state, frame, &peers, media_path);\n"
     "    peers.len()",
     "queue_story(state, frame, &peers, media_path)"),
    ("    // deduped against live delivery on their next online.\n"
     "    Ok(peers.len())",
     "    // deduped against live delivery on their next online.\n"
     "    crate::story_dht_app::queue_story(state, &frame, &peers, Some(&spool));\n"
     "    Ok(peers.len())",
     "queue_story(state, &frame, &peers, Some(&spool))"),
])

print("changed:", ", ".join(changed) if changed else "(none, already wired)")
sys.exit(0)
