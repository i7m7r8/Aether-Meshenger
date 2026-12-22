//! Mock-network end-to-end tests for RTCP feedback repair.
//!
//! Everything here goes through the public `aether-media` API:
//! the VP8 reorder assembler (`aether_media::vp8_reorder`) is the
//! receiver, a packet cache in this file is the mock sender, and
//! the SDP test uses the public peer-connection helpers. The only
//! non-`aether-media` item is the `webrtc` dev-dependency's
//! `TokioRuntime::block_on`, used purely as a test executor
//! (`tokio` itself is not a dev-dependency of this crate).
//!
//! Covered:
//! - assembler NACK list -> simulated retransmit from the sender
//!   cache -> frame repaired byte-identical, no PLI raised;
//! - PLI edge-trigger, repeat while unanswered, delta dropped
//!   until a keyframe clears the latched PLI state;
//! - SDP offer/answer advertise exactly the implemented RTCP
//!   feedback (`nack`, `nack pli`, `transport-cc`) and none of
//!   the unimplemented feedback (`remb`, `fir`, RTX).

use std::collections::{BTreeMap, BTreeSet};

use aether_media::vp8_reorder::{ReorderOutput, Vp8ReorderAssembler, Vp8ReorderConfig};
use aether_media::{
    IceConfig, SdpOffer, add_audio_track, add_video_track, create_answer, create_offer,
    create_peer_connection_configured, handle_answer,
};
use webrtc::runtime::{Runtime as _, TokioRuntime};

/// Reorder deadline used by these tests, in milliseconds.
const DEADLINE_MS: u64 = 150;
/// NACK re-report interval used by these tests, in milliseconds.
const NACK_REPEAT_MS: u64 = 100;
/// PLI re-raise interval used by these tests, in milliseconds.
const PLI_REPEAT_MS: u64 = 500;

/// Receiver assembler with explicit, deterministic timings.
fn assembler() -> Vp8ReorderAssembler {
    Vp8ReorderAssembler::new(Vp8ReorderConfig {
        deadline_ms: DEADLINE_MS,
        nack_repeat_ms: NACK_REPEAT_MS,
        pli_repeat_ms: PLI_REPEAT_MS,
        ..Vp8ReorderConfig::default()
    })
}

/// Deterministic frame bytes: VP8 tag byte (bit 0 clear for a
/// keyframe, set for a delta) followed by a seed-dependent
/// pattern, so a repaired frame can be compared byte for byte
/// against what the mock sender originally packetised.
fn frame_data(keyframe: bool, seed: u8, len: usize) -> Vec<u8> {
    let mut data: Vec<u8> = (0..len)
        .map(|index| {
            let index = u8::try_from(index & 0xff).unwrap_or(0);
            seed.wrapping_add(index.wrapping_mul(37)).wrapping_add(11)
        })
        .collect();
    if let Some(first) = data.first_mut() {
        *first = u8::from(!keyframe);
    }
    data
}

/// Build an RFC 7741 VP8 payload: extended descriptor with a
/// 15-bit `PictureID`, S bit per `frame_start`, `PartID` 0.
fn payload(picture_id: u16, frame_start: bool, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | (u8::from(frame_start) << 4), 0x80];
    out.push(0x80 | u8::try_from((picture_id >> 8) & 0x7f).unwrap_or(0));
    out.push(u8::try_from(picture_id & 0xff).unwrap_or(0));
    out.extend_from_slice(data);
    out
}

/// One packet as the mock sender put it on the wire.
#[derive(Clone, Debug)]
struct MockPacket {
    sequence: u16,
    timestamp: u32,
    marker: bool,
    payload: Vec<u8>,
}

/// Mock sender packetiser: split `data` into `chunk_len`-byte
/// fragments with consecutive sequence numbers, marker on the
/// last fragment.
fn packetise(
    start_sequence: u16,
    timestamp: u32,
    picture_id: u16,
    data: &[u8],
    chunk_len: usize,
) -> Vec<MockPacket> {
    let parts: Vec<&[u8]> = data.chunks(chunk_len.max(1)).collect();
    parts
        .iter()
        .enumerate()
        .map(|(index, part)| MockPacket {
            sequence: start_sequence.wrapping_add(u16::try_from(index).unwrap_or(0)),
            timestamp,
            marker: index + 1 == parts.len(),
            payload: payload(picture_id, index == 0, part),
        })
        .collect()
}

/// Feed one mock packet into the receiver assembler.
fn feed(assembler: &mut Vp8ReorderAssembler, packet: &MockPacket, now_ms: u64) -> ReorderOutput {
    assembler.feed(
        packet.sequence,
        packet.timestamp,
        packet.marker,
        &packet.payload,
        now_ms,
    )
}

#[test]
fn nack_list_drives_retransmit_and_frame_is_repaired_byte_identical() {
    // Mock sender: one keyframe, packetised and kept in a
    // retransmit cache keyed by sequence number, exactly the
    // cache a real sender's NACK responder answers from.
    let frame = frame_data(true, 0x5a, 263);
    let packets = packetise(1000, 90_000, 7, &frame, 64);
    assert_eq!(packets.len(), 5);
    let sender_cache: BTreeMap<u16, MockPacket> = packets
        .iter()
        .map(|packet| (packet.sequence, packet.clone()))
        .collect();

    // The network drops fragments 1 and 3 (sequences 1001 and
    // 1003); the rest arrive in order.
    let dropped: BTreeSet<u16> = [1001, 1003].into_iter().collect();
    let mut receiver = assembler();
    let mut nacked: BTreeSet<u16> = BTreeSet::new();
    for (tick, packet) in packets
        .iter()
        .filter(|packet| !dropped.contains(&packet.sequence))
        .enumerate()
    {
        let out = feed(&mut receiver, packet, u64::try_from(tick).unwrap_or(0) * 10);
        assert!(
            out.frames.is_empty(),
            "frame with holes must not be delivered: {out:?}"
        );
        assert!(!out.pli_needed, "a repairable gap must not raise PLI");
        assert!(!out.pli_requested, "a repairable gap must not raise PLI");
        for sequence in &out.nack {
            assert!(
                dropped.contains(sequence),
                "NACK must name only truly missing sequences, got {sequence}"
            );
        }
        nacked.extend(out.nack);
    }

    // The assembler's NACK list is exactly the dropped set:
    // nothing missing from the report, nothing spurious in it.
    assert_eq!(nacked, dropped);

    // Simulated retransmit: the sender answers the NACK list
    // from its cache, in list order, inside the reorder
    // deadline. The frame completes only when the last hole is
    // filled, and it is byte-identical to the original.
    let mut repaired = Vec::new();
    for (index, sequence) in nacked.iter().enumerate() {
        let retransmit = sender_cache
            .get(sequence)
            .expect("sender cache holds every NACKed sequence");
        let out = feed(
            &mut receiver,
            retransmit,
            30 + u64::try_from(index).unwrap_or(0) * 10,
        );
        assert!(!out.pli_needed, "repair must not raise PLI");
        if index + 1 < nacked.len() {
            assert!(
                out.frames.is_empty(),
                "frame must wait for every retransmit: {out:?}"
            );
        }
        repaired.extend(out.frames);
    }
    assert_eq!(repaired.len(), 1);
    assert_eq!(
        repaired[0].data, frame,
        "repaired frame must be byte-identical"
    );
    assert!(repaired[0].keyframe);
    assert_eq!(repaired[0].picture_id, Some(7));
    assert_eq!(repaired[0].timestamp, 90_000);
    assert!(!receiver.pli_needed());
    assert!(!receiver.awaiting_keyframe());

    let stats = receiver.stats();
    assert_eq!(stats.frames_delivered, 1);
    assert_eq!(stats.keyframes_delivered, 1);
    assert_eq!(stats.abandoned_frames, 0);
    assert_eq!(stats.gaps, 2);
    assert_eq!(stats.nack_reported, 2);

    // A duplicate retransmit after repair is dropped, not
    // delivered a second time.
    let duplicate = sender_cache.get(&1003).expect("cached packet");
    let out = feed(&mut receiver, duplicate, 50);
    assert_eq!(out.frames, [] as [aether_media::AssembledFrame; 0]);
    assert_eq!(receiver.stats().duplicates, 1);
    assert_eq!(receiver.stats().frames_delivered, 1);
}

#[test]
fn pli_edges_then_repeats_until_keyframe_clears_it() {
    let mut receiver = assembler();

    // A keyframe first, so the stream is synchronised and no
    // PLI is latched.
    let key = frame_data(true, 0x21, 40);
    let key_packets = packetise(200, 1000, 1, &key, 64);
    assert_eq!(key_packets.len(), 1);
    let out = feed(&mut receiver, &key_packets[0], 0);
    assert_eq!(out.frames.len(), 1);
    assert_eq!(out.frames[0].data, key);
    assert!(!out.pli_needed);

    // Delta frame (picture 2): the middle fragment is lost and
    // never retransmitted. The gap opens a NACK, but PLI must
    // not fire while repair is still possible.
    let delta = frame_data(false, 0x32, 150);
    let delta_packets = packetise(201, 2000, 2, &delta, 64);
    assert_eq!(delta_packets.len(), 3);
    let out = feed(&mut receiver, &delta_packets[0], 33);
    assert_eq!(out.frames, [] as [aether_media::AssembledFrame; 0]);
    assert!(!out.pli_needed);
    let out = feed(&mut receiver, &delta_packets[2], 33);
    assert_eq!(out.nack, vec![202]);
    assert_eq!(out.frames, [] as [aether_media::AssembledFrame; 0]);
    assert!(!out.pli_needed, "gap alone must not raise PLI yet");
    assert!(!out.pli_requested);

    // Still-missing sequence is re-NACKed on the repeat
    // interval, still without PLI.
    let out = receiver.poll(33 + NACK_REPEAT_MS);
    assert_eq!(out.nack, vec![202]);
    assert!(!out.pli_requested);
    assert!(!out.pli_needed);

    // Just before the reorder deadline: no PLI edge yet.
    let out = receiver.poll(33 + DEADLINE_MS - 1);
    assert!(!out.pli_requested);
    assert!(!out.pli_needed);

    // Deadline passes with the hole unrepaired: the frame is
    // abandoned and the PLI edge fires exactly here.
    let pli_edge_ms = 33 + DEADLINE_MS;
    let out = receiver.poll(pli_edge_ms);
    assert!(out.pli_requested, "PLI edge must fire at the deadline");
    assert!(out.pli_needed);
    assert!(receiver.pli_needed());
    assert!(receiver.awaiting_keyframe());
    assert_eq!(receiver.stats().abandoned_frames, 1);

    // Edge-triggered, not level-triggered: polling again before
    // the repeat interval does not re-request, but the latched
    // need stays visible.
    let out = receiver.poll(pli_edge_ms + 1);
    assert!(!out.pli_requested);
    assert!(out.pli_needed);
    let out = receiver.poll(pli_edge_ms + PLI_REPEAT_MS - 1);
    assert!(!out.pli_requested);
    assert!(out.pli_needed);

    // Unanswered PLI repeats on its interval...
    let pli_repeat_ms = pli_edge_ms + PLI_REPEAT_MS;
    let out = receiver.poll(pli_repeat_ms);
    assert!(out.pli_requested, "unanswered PLI must repeat");
    assert!(out.pli_needed);
    // ...and then goes quiet until the next interval.
    let out = receiver.poll(pli_repeat_ms + 1);
    assert!(!out.pli_requested);
    assert!(out.pli_needed);

    // A complete delta frame arriving while PLI is latched is
    // dropped: it references the lost frame and would corrupt
    // the decoder. PLI stays latched (and does not re-fire
    // early just because a packet arrived).
    let dropped_delta = frame_data(false, 0x43, 40);
    let dropped_packets = packetise(204, 3000, 3, &dropped_delta, 64);
    let out = feed(&mut receiver, &dropped_packets[0], pli_repeat_ms + 17);
    assert!(out.frames.is_empty(), "delta after loss must be dropped");
    assert!(out.pli_needed);
    assert!(!out.pli_requested);
    assert_eq!(receiver.stats().dropped_delta_frames, 1);

    // The sender answers PLI with a keyframe: delivered
    // byte-identical, PLI latch clears.
    let recovery_key = frame_data(true, 0x54, 40);
    let recovery_packets = packetise(205, 4000, 4, &recovery_key, 64);
    let out = feed(&mut receiver, &recovery_packets[0], pli_repeat_ms + 50);
    assert_eq!(out.frames.len(), 1);
    assert_eq!(out.frames[0].data, recovery_key);
    assert!(out.frames[0].keyframe);
    assert!(!out.pli_needed);
    assert!(!receiver.pli_needed());
    assert!(!receiver.awaiting_keyframe());
    assert_eq!(receiver.stats().keyframes_delivered, 2);

    // No further PLI requests once recovered, however long the
    // receiver polls.
    let out = receiver.poll(pli_repeat_ms + 10 * PLI_REPEAT_MS);
    assert!(!out.pli_requested);
    assert!(!out.pli_needed);
}

/// Feedback tokens from every `a=rtcp-fb:` line, with the
/// payload-type token stripped (e.g. `nack`, `nack pli`,
/// `transport-cc`).
fn rtcp_feedback(sdp: &str) -> Vec<String> {
    sdp.lines()
        .filter_map(|line| line.trim().strip_prefix("a=rtcp-fb:"))
        .filter_map(|rest| {
            let mut tokens = rest.split_whitespace();
            let _payload_type = tokens.next()?;
            let feedback: Vec<&str> = tokens.collect();
            (!feedback.is_empty()).then(|| feedback.join(" "))
        })
        .collect()
}

/// Codec names from every `a=rtpmap:` line (e.g. `opus`, `VP8`).
fn rtpmap_codecs(sdp: &str) -> Vec<String> {
    sdp.lines()
        .filter_map(|line| line.trim().strip_prefix("a=rtpmap:"))
        .filter_map(|rest| rest.split_whitespace().nth(1))
        .filter_map(|codec| codec.split('/').next())
        .map(str::to_string)
        .collect()
}

/// The SDP feedback contract: exactly the feedback the stack
/// implements is advertised, and unimplemented feedback is not.
fn assert_feedback_contract(description: &SdpOffer, label: &str) {
    assert!(
        description.has_video(),
        "{label} must carry video: {}",
        description.sdp
    );
    let feedback = rtcp_feedback(&description.sdp);
    for required in ["nack", "nack pli", "transport-cc"] {
        assert!(
            feedback.iter().any(|entry| entry == required),
            "{label} SDP must advertise implemented feedback {required:?}, \
             rtcp-fb entries: {feedback:?}\n{}",
            description.sdp
        );
    }
    for entry in &feedback {
        assert!(
            !entry.contains("remb"),
            "{label} SDP must not advertise unimplemented REMB: {entry:?}\n{}",
            description.sdp
        );
        assert!(
            entry != "ccm fir" && !entry.split_whitespace().any(|token| token == "fir"),
            "{label} SDP must not advertise unimplemented FIR: {entry:?}\n{}",
            description.sdp
        );
    }
    let codecs = rtpmap_codecs(&description.sdp);
    assert!(
        codecs.iter().any(|codec| codec.eq_ignore_ascii_case("VP8")),
        "{label} SDP must negotiate VP8, codecs: {codecs:?}\n{}",
        description.sdp
    );
    assert!(
        !codecs.iter().any(|codec| codec.eq_ignore_ascii_case("rtx")),
        "{label} SDP must not advertise an RTX repair codec, codecs: {codecs:?}\n{}",
        description.sdp
    );
}

#[test]
fn offer_and_answer_advertise_only_implemented_feedback() {
    TokioRuntime.block_on(Box::pin(async {
        // Direct-only ICE: SDP generation must not contact any
        // STUN/TURN server.
        let ice = IceConfig::direct_only();
        let initiator = Box::pin(create_peer_connection_configured(None, None, None, &ice))
            .await
            .expect("initiator peer connection");
        let responder = Box::pin(create_peer_connection_configured(None, None, None, &ice))
            .await
            .expect("responder peer connection");

        let _initiator_audio = add_audio_track(&initiator).await.expect("initiator audio");
        let _initiator_video = add_video_track(&initiator).await.expect("initiator video");
        let _responder_audio = add_audio_track(&responder).await.expect("responder audio");
        let _responder_video = add_video_track(&responder).await.expect("responder video");

        let offer = create_offer(&initiator).await.expect("create offer");
        assert_eq!(offer.sdp_type, "offer");
        assert_feedback_contract(&offer, "offer");

        let answer = create_answer(&responder, &offer)
            .await
            .expect("create answer");
        assert_eq!(answer.sdp_type, "answer");
        assert_feedback_contract(&answer, "answer");

        handle_answer(&initiator, &answer)
            .await
            .expect("initiator accepts the answer");

        initiator.close().await.expect("close initiator");
        responder.close().await.expect("close responder");
    }));
}
