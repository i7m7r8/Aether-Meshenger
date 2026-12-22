//! Transfer-security regressions (V6), black-box over the
//! public API only (`aether_messaging::transfer_control`,
//! `aether_messaging::content_index`, and the purpose gate
//! in `aether_p2p` that `transfer_control` re-exports).
//!
//! Covered: purpose-gate refusal, the hold-until-accept
//! spool gate, control-op refusal (foreign transfer id,
//! terminal phase, hash mismatch, conflicting re-offer),
//! multi-source planner bounds for both planners,
//! `coalesce_indexes` at `u32::MAX`, and range validation
//! before expansion.
//!
//! Former API gaps, now closed and asserted below:
//! control-op direction (`TransferParty` +
//! `allowed_from_peer`/`apply_as`, wired into the app
//! frame handler), unknown-transfer hold admission
//! (`unknown_transfer_spool_allowed`, the app chunk/header
//! gate), bounded `expand_ranges` (shape-validated,
//! over-cap refused, `Result`), and channel name/purpose
//! binding in `negotiate_channel`.

use aether_messaging::capabilities::CapabilityGate;
use aether_messaging::content_index::{
    ChunkBitmap, ChunkSpan, HolderSource, plan_for_missing_spans,
    plan_multi_source as plan_content_multi_source,
};
use aether_messaging::envelope::CustomFrame;
use aether_messaging::transfer_control::{
    ChannelDecision, ChannelPurpose, ChannelRequest, ChunkRange, HolderRanges, MAX_MISSING_RANGES,
    SendMode, TRANSFER_CONTROL_FRAME_KIND, TRANSFER_CONTROL_PROTOCOL, TransferControl,
    TransferControlState, TransferEndReason, TransferOffer, TransferParty, TransferPhase,
    channel_name_for_purpose, channel_name_matches_purpose, chunk_spool_allowed, coalesce_indexes,
    decide_send_mode, expand_ranges, negotiate_channel,
    plan_multi_source as plan_transfer_multi_source, unknown_transfer_spool_allowed,
    valid_channel_name, validate_ranges,
};
use aether_p2p::{PeerTrust, channel_allowed};
use uuid::Uuid;

const HASH: &str = "abababababababababababababababababababababababababababababababab";

fn offer() -> TransferOffer {
    // 200_000 bytes at 64 KiB chunks = 4 chunks.
    TransferOffer::new(Uuid::from_u128(1), "file.bin", 200_000, HASH, None)
        .expect("fixture offer is valid")
}

fn range(start: u32, end: u32) -> ChunkRange {
    ChunkRange { start, end }
}

#[test]
fn purpose_gate_refuses_bulk_transfer_for_unknown_and_banned_peers() {
    // Bulk chunks never flow to a peer who has not been
    // accepted (or is blocked), whatever it asks for.
    assert!(!channel_allowed(
        PeerTrust::Unknown,
        ChannelPurpose::BulkTransfer
    ));
    assert!(!channel_allowed(
        PeerTrust::Banned,
        ChannelPurpose::BulkTransfer
    ));
    assert!(channel_allowed(
        PeerTrust::Accepted,
        ChannelPurpose::BulkTransfer
    ));
    assert!(channel_allowed(
        PeerTrust::OwnDevice,
        ChannelPurpose::BulkTransfer
    ));
    // Banned opens nothing; unknown opens first-contact
    // messaging only; device sync is own-device only.
    for purpose in ChannelPurpose::ALL {
        assert!(!channel_allowed(PeerTrust::Banned, purpose));
        assert_eq!(
            channel_allowed(PeerTrust::Unknown, purpose),
            matches!(purpose, ChannelPurpose::Messaging | ChannelPurpose::Relay)
        );
    }
    assert!(!channel_allowed(
        PeerTrust::Accepted,
        ChannelPurpose::DeviceSync
    ));
    // Unknown purpose bytes are refused, never guessed.
    for byte in [0_u8, 8, 255] {
        assert_eq!(ChannelPurpose::from_wire_byte(byte), None);
    }
    assert_eq!(
        ChannelPurpose::from_wire_byte(ChannelPurpose::BulkTransfer.to_wire_byte()),
        Some(ChannelPurpose::BulkTransfer)
    );
}

#[test]
fn channel_negotiation_refuses_malformed_names_and_disjoint_versions() {
    let request = ChannelRequest {
        name: "aether/file-transfer".to_string(),
        purpose: ChannelPurpose::BulkTransfer,
        min_version: 1,
        max_version: 3,
    };
    assert_eq!(
        negotiate_channel(&request, 2, 5),
        ChannelDecision::Accepted(3)
    );
    // No common version, either way round.
    assert_eq!(negotiate_channel(&request, 4, 5), ChannelDecision::Refused);
    assert_eq!(negotiate_channel(&request, 0, 0), ChannelDecision::Refused);
    // Inverted ranges on either side refuse.
    let inverted = ChannelRequest {
        min_version: 3,
        max_version: 1,
        ..request.clone()
    };
    assert_eq!(negotiate_channel(&inverted, 1, 3), ChannelDecision::Refused);
    assert_eq!(negotiate_channel(&request, 5, 2), ChannelDecision::Refused);
    // Malformed names refuse even at a common version.
    for name in [
        "",
        "/aether/file-transfer",
        "aether/file-transfer/",
        "aether//file-transfer",
        "Aether/File-Transfer",
        "aether/file transfer",
        "aether/file.transfer",
        "../file-transfer",
    ] {
        assert!(!valid_channel_name(name), "{name:?} must be invalid");
        let bad = ChannelRequest {
            name: name.to_string(),
            ..request.clone()
        };
        assert_eq!(negotiate_channel(&bad, 1, 3), ChannelDecision::Refused);
    }
    let long = "a".repeat(129);
    assert!(!valid_channel_name(&long));
    // Name/purpose binding: another purpose's channel name
    // refuses even at a common version, for every purpose;
    // the canonical name (and the bulk alias) negotiates.
    for purpose in ChannelPurpose::ALL {
        let canonical = ChannelRequest {
            name: channel_name_for_purpose(purpose).to_string(),
            purpose,
            min_version: 1,
            max_version: 1,
        };
        assert_eq!(
            negotiate_channel(&canonical, 1, 1),
            ChannelDecision::Accepted(1)
        );
        assert!(channel_name_matches_purpose(&canonical.name, purpose));
        for other in ChannelPurpose::ALL {
            if other != purpose {
                let mismatched = ChannelRequest {
                    name: channel_name_for_purpose(other).to_string(),
                    ..canonical.clone()
                };
                assert_eq!(
                    negotiate_channel(&mismatched, 1, 1),
                    ChannelDecision::Refused,
                    "{purpose:?} under {other:?} name must refuse"
                );
            }
        }
    }
    let bulk_alias = ChannelRequest {
        name: "aether/bulk-transfer".to_string(),
        purpose: ChannelPurpose::BulkTransfer,
        min_version: 1,
        max_version: 1,
    };
    assert_eq!(
        negotiate_channel(&bulk_alias, 1, 1),
        ChannelDecision::Accepted(1)
    );
    // An unknown purpose string does not parse at all; the
    // documented legacy alias still maps to bulk transfer.
    let unknown: Result<ChannelRequest, _> = serde_json::from_str(
        r#"{"name":"aether/file-transfer","purpose":"evil","min_version":1,"max_version":1}"#,
    );
    assert!(unknown.is_err());
    let legacy: ChannelRequest = serde_json::from_str(
        r#"{"name":"aether/file-transfer","purpose":"file_transfer","min_version":1,"max_version":1}"#,
    )
    .expect("legacy purpose alias parses");
    assert_eq!(legacy.purpose, ChannelPurpose::BulkTransfer);
}

#[test]
fn hold_gate_spools_only_after_accept() {
    assert_eq!(decide_send_mode(true), SendMode::HoldUntilAccept);
    assert_eq!(decide_send_mode(false), SendMode::LegacyPush);
    // Hold path: nothing spools before Accept, while
    // paused, or after a terminal phase.
    for phase in [
        TransferPhase::Offered,
        TransferPhase::Paused,
        TransferPhase::Complete,
        TransferPhase::Ended,
    ] {
        assert!(
            !chunk_spool_allowed(SendMode::HoldUntilAccept, phase),
            "hold path must not spool in {phase:?}"
        );
    }
    assert!(chunk_spool_allowed(
        SendMode::HoldUntilAccept,
        TransferPhase::Active
    ));
    // Legacy push has no offer phase, but terminal still
    // never spools.
    for phase in [
        TransferPhase::Offered,
        TransferPhase::Active,
        TransferPhase::Paused,
    ] {
        assert!(chunk_spool_allowed(SendMode::LegacyPush, phase));
    }
    for phase in [TransferPhase::Complete, TransferPhase::Ended] {
        assert!(!chunk_spool_allowed(SendMode::LegacyPush, phase));
    }
    // Unknown transfer (no offer on record): fail-closed
    // for capable and unknown-capability senders — they
    // must offer first. Only legacy (advertised without
    // transfer control) and own devices spool unknown.
    assert!(!unknown_transfer_spool_allowed(
        CapabilityGate::Supported,
        false
    ));
    assert!(!unknown_transfer_spool_allowed(
        CapabilityGate::Unknown,
        false
    ));
    assert!(unknown_transfer_spool_allowed(
        CapabilityGate::Unsupported,
        false
    ));
    assert!(unknown_transfer_spool_allowed(
        CapabilityGate::Supported,
        true
    ));
    assert!(unknown_transfer_spool_allowed(
        CapabilityGate::Unknown,
        true
    ));
}

#[test]
#[expect(clippy::too_many_lines)]
fn control_ops_for_a_foreign_transfer_are_refused_without_state_change() {
    let offered = offer();
    let foreign = Uuid::from_u128(2);
    let ops = [
        TransferControl::Offer {
            protocol: TRANSFER_CONTROL_PROTOCOL,
            offer: TransferOffer::new(foreign, "file.bin", 200_000, HASH, None)
                .expect("foreign offer is valid"),
            conversation_id: None,
            media_kind: None,
        },
        TransferControl::Accept {
            transfer_id: foreign,
            missing: vec![range(0, 3)],
        },
        TransferControl::Pause {
            transfer_id: foreign,
        },
        TransferControl::Resume {
            transfer_id: foreign,
            missing: vec![range(0, 3)],
        },
        TransferControl::End {
            transfer_id: foreign,
            reason: TransferEndReason::Cancelled,
        },
        TransferControl::Complete {
            transfer_id: foreign,
        },
        TransferControl::AlreadyHave {
            transfer_id: foreign,
            blake3_hex: HASH.to_string(),
        },
        TransferControl::HolderAdvertise {
            transfer_id: foreign,
            blake3_hex: HASH.to_string(),
            conversation_id: "group".to_string(),
            held: vec![range(0, 3)],
        },
        TransferControl::Fetch {
            transfer_id: foreign,
            blake3_hex: HASH.to_string(),
            conversation_id: "group".to_string(),
            missing: vec![range(0, 3)],
        },
        TransferControl::FetchFailed {
            transfer_id: foreign,
            reason: TransferEndReason::Stalled,
        },
    ];
    for op in &ops {
        let mut state = TransferControlState::new(offered.clone());
        assert!(state.apply(op).is_err(), "{op:?} must be refused");
        assert_eq!(state.phase, TransferPhase::Offered);
        assert_eq!(state.end_reason, None);
    }
    // Direction: every op is allowed from exactly the side
    // that may send it (End/Fetch from either), and
    // `apply_as` refuses the wrong side with no state
    // change. This is the predicate the app frame handler
    // enforces per waiting-entry direction.
    let id = offered.transfer_id;
    let receiver_ops = [
        TransferControl::Accept {
            transfer_id: id,
            missing: vec![range(0, 3)],
        },
        TransferControl::Resume {
            transfer_id: id,
            missing: vec![range(0, 3)],
        },
        TransferControl::Pause { transfer_id: id },
        TransferControl::Complete { transfer_id: id },
        TransferControl::AlreadyHave {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
        },
    ];
    let sender_ops = [
        TransferControl::Offer {
            protocol: TRANSFER_CONTROL_PROTOCOL,
            offer: offered.clone(),
            conversation_id: None,
            media_kind: None,
        },
        TransferControl::HolderAdvertise {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
            conversation_id: Uuid::from_u128(3).to_string(),
            held: vec![range(0, 3)],
        },
        TransferControl::FetchFailed {
            transfer_id: id,
            reason: TransferEndReason::Stalled,
        },
    ];
    for op in &receiver_ops {
        assert!(
            op.allowed_from_peer(TransferParty::Sender),
            "{op:?} from receiver"
        );
        assert!(
            !op.allowed_from_peer(TransferParty::Receiver),
            "{op:?} from sender"
        );
        let mut state = TransferControlState::new(offered.clone());
        assert!(state.apply_as(TransferParty::Receiver, op).is_err());
        assert_eq!(state.phase, TransferPhase::Offered);
    }
    for op in &sender_ops {
        assert!(
            op.allowed_from_peer(TransferParty::Receiver),
            "{op:?} from sender"
        );
        assert!(
            !op.allowed_from_peer(TransferParty::Sender),
            "{op:?} from receiver"
        );
        let mut state = TransferControlState::new(offered.clone());
        assert!(state.apply_as(TransferParty::Sender, op).is_err());
        assert_eq!(state.phase, TransferPhase::Offered);
    }
    for op in [
        TransferControl::End {
            transfer_id: id,
            reason: TransferEndReason::Cancelled,
        },
        TransferControl::Fetch {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
            conversation_id: Uuid::from_u128(3).to_string(),
            missing: vec![range(0, 1)],
        },
    ] {
        assert!(op.allowed_from_peer(TransferParty::Sender));
        assert!(op.allowed_from_peer(TransferParty::Receiver));
    }
    // The right side still applies: receiver Accept to the
    // sender expands the missing ranges.
    let mut state = TransferControlState::new(offered);
    assert_eq!(
        state
            .apply_as(TransferParty::Sender, &receiver_ops[0])
            .expect("accept from receiver applies"),
        vec![0, 1, 2, 3]
    );
}

#[test]
fn control_terminal_phases_and_hash_checks_refuse() {
    let offered = offer();
    let id = offered.transfer_id;
    // Ended is final: no accept/resume/complete/already-have
    // resurrects it, and a second End does not rewrite the
    // recorded reason.
    let mut state = TransferControlState::new(offered.clone());
    state
        .apply(&TransferControl::End {
            transfer_id: id,
            reason: TransferEndReason::Declined,
        })
        .expect("decline applies");
    for op in [
        TransferControl::Accept {
            transfer_id: id,
            missing: vec![range(0, 3)],
        },
        TransferControl::Resume {
            transfer_id: id,
            missing: vec![range(0, 3)],
        },
        TransferControl::Complete { transfer_id: id },
        TransferControl::AlreadyHave {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
        },
    ] {
        assert!(state.apply(&op).is_err(), "{op:?} after End must refuse");
        assert_eq!(state.phase, TransferPhase::Ended);
    }
    state
        .apply(&TransferControl::End {
            transfer_id: id,
            reason: TransferEndReason::Cancelled,
        })
        .expect("duplicate End is idempotent");
    assert_eq!(state.end_reason, Some(TransferEndReason::Declined));
    // Complete is final against a late accept, and a late
    // cancel cannot un-complete it.
    let mut state = TransferControlState::new(offered.clone());
    state
        .apply(&TransferControl::Complete { transfer_id: id })
        .expect("complete applies");
    assert!(
        state
            .apply(&TransferControl::Accept {
                transfer_id: id,
                missing: vec![range(0, 3)],
            })
            .is_err()
    );
    state
        .apply(&TransferControl::End {
            transfer_id: id,
            reason: TransferEndReason::Cancelled,
        })
        .expect("late End is absorbed");
    assert_eq!(state.phase, TransferPhase::Complete);
    // Wrong-hash already-have / fetch refuse with no phase
    // change; the exact hash (any case) completes.
    let mut state = TransferControlState::new(offered);
    let wrong = "cd".repeat(32);
    assert!(
        state
            .apply(&TransferControl::AlreadyHave {
                transfer_id: id,
                blake3_hex: wrong.clone(),
            })
            .is_err()
    );
    assert!(
        state
            .apply(&TransferControl::Fetch {
                transfer_id: id,
                blake3_hex: wrong,
                conversation_id: "group".to_string(),
                missing: vec![range(0, 1)],
            })
            .is_err()
    );
    assert_eq!(state.phase, TransferPhase::Offered);
    state
        .apply(&TransferControl::AlreadyHave {
            transfer_id: id,
            blake3_hex: HASH.to_uppercase(),
        })
        .expect("exact hash completes");
    assert_eq!(state.phase, TransferPhase::Complete);
}

#[test]
fn control_conflicting_reoffer_and_invalid_ranges_refuse() {
    let offered = offer();
    let id = offered.transfer_id;
    let mut state = TransferControlState::new(offered.clone());
    // Identical re-offer is idempotent; a re-offer under the
    // same id with different content is refused.
    let same = TransferControl::Offer {
        protocol: TRANSFER_CONTROL_PROTOCOL,
        offer: offered,
        conversation_id: None,
        media_kind: None,
    };
    assert_eq!(
        state.apply(&same).expect("duplicate offer"),
        Vec::<u32>::new()
    );
    let conflicting = TransferControl::Offer {
        protocol: TRANSFER_CONTROL_PROTOCOL,
        offer: TransferOffer::new(id, "file.bin", 100_000, HASH, None)
            .expect("conflicting offer is well-formed"),
        conversation_id: None,
        media_kind: None,
    };
    assert!(state.apply(&conflicting).is_err());
    assert_eq!(state.phase, TransferPhase::Offered);
    // Invalid ranges in accept / holder-advertise / fetch
    // refuse before any phase change or expansion — in
    // particular the `u32::MAX` end a hostile peer would
    // use to force a giant resend list.
    for op in [
        TransferControl::Accept {
            transfer_id: id,
            missing: vec![range(0, u32::MAX)],
        },
        TransferControl::Resume {
            transfer_id: id,
            missing: vec![range(3, 4)],
        },
        TransferControl::HolderAdvertise {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
            conversation_id: "group".to_string(),
            held: vec![range(2, 1)],
        },
        TransferControl::Fetch {
            transfer_id: id,
            blake3_hex: HASH.to_string(),
            conversation_id: "group".to_string(),
            missing: vec![range(0, 2), range(2, 3)],
        },
    ] {
        assert!(state.apply(&op).is_err(), "{op:?} must be refused");
        assert_eq!(state.phase, TransferPhase::Offered);
    }
}

#[test]
fn control_frame_parsing_refuses_wrong_kind_newer_protocol_and_bad_offer() {
    let frame = |payload: &str| CustomFrame {
        kind: TRANSFER_CONTROL_FRAME_KIND.to_string(),
        payload_json: payload.to_string(),
    };
    let offer_json = format!(
        r#"{{"transfer_id":"{}","name":"file.bin","size_bytes":200000,"total_chunks":4,"blake3_hex":"{HASH}"}}"#,
        Uuid::from_u128(1)
    );
    // The well-formed offer parses; each mutation refuses.
    let good =
        format!(r#"{{"op":"offer","protocol":{TRANSFER_CONTROL_PROTOCOL},"offer":{offer_json}}}"#);
    assert!(TransferControl::from_custom_frame(&frame(&good)).is_ok());
    let wrong_kind = CustomFrame {
        kind: "not_transfer_control".to_string(),
        payload_json: good.clone(),
    };
    assert!(TransferControl::from_custom_frame(&wrong_kind).is_err());
    assert!(TransferControl::from_custom_frame(&frame("not json")).is_err());
    assert!(TransferControl::from_custom_frame(&frame(r#"{"op":"explode"}"#)).is_err());
    let newer = format!(
        r#"{{"op":"offer","protocol":{},"offer":{offer_json}}}"#,
        TRANSFER_CONTROL_PROTOCOL + 1
    );
    assert!(TransferControl::from_custom_frame(&frame(&newer)).is_err());
    // Chunk count disagreeing with size, and a malformed
    // hash, are refused at parse time.
    let bad_chunks = good.replace(r#""total_chunks":4"#, r#""total_chunks":999"#);
    assert!(TransferControl::from_custom_frame(&frame(&bad_chunks)).is_err());
    let bad_hash = good.replace(HASH, "zz");
    assert!(TransferControl::from_custom_frame(&frame(&bad_hash)).is_err());
    // A path-bearing name is not a sanitised offer name.
    let bad_name = good.replace("file.bin", "../../etc/passwd");
    assert!(TransferControl::from_custom_frame(&frame(&bad_name)).is_err());
    // Fetch / holder-advertise / already-have shapes are
    // checked at parse: malformed hash, non-UUID
    // conversation, and inverted/overlapping ranges refuse
    // before any holder work is planned.
    let id = Uuid::from_u128(1);
    let conv = Uuid::from_u128(3);
    let fetch = |hash: &str, conversation: &str, missing: &str| {
        format!(
            r#"{{"op":"fetch","transfer_id":"{id}","blake3_hex":"{hash}","conversation_id":"{conversation}","missing":{missing}}}"#
        )
    };
    let good_fetch = fetch(HASH, &conv.to_string(), r#"[{"start":0,"end":1}]"#);
    assert!(TransferControl::from_custom_frame(&frame(&good_fetch)).is_ok());
    for bad in [
        fetch("zz", &conv.to_string(), r#"[{"start":0,"end":1}]"#),
        fetch(HASH, "group", r#"[{"start":0,"end":1}]"#),
        fetch(HASH, &conv.to_string(), r#"[{"start":2,"end":1}]"#),
        fetch(
            HASH,
            &conv.to_string(),
            r#"[{"start":0,"end":2},{"start":2,"end":3}]"#,
        ),
        format!(
            r#"{{"op":"holder_advertise","transfer_id":"{id}","blake3_hex":"{HASH}","conversation_id":"{conv}","held":[{{"start":3,"end":2}}]}}"#
        ),
        format!(r#"{{"op":"already_have","transfer_id":"{id}","blake3_hex":"zz"}}"#),
    ] {
        assert!(
            TransferControl::from_custom_frame(&frame(&bad)).is_err(),
            "{bad} must refuse"
        );
    }
}

#[test]
fn validate_ranges_enforces_bounds_order_and_count() {
    // Accepted shapes: empty, adjacent, up to the last chunk.
    assert!(validate_ranges(&[], 4).is_ok());
    assert!(validate_ranges(&[range(0, 0), range(1, 1), range(3, 3)], 4).is_ok());
    assert!(validate_ranges(&[range(0, 3)], 4).is_ok());
    // Refused shapes.
    for (ranges, total) in [
        (vec![range(0, 4)], 4),              // end == total
        (vec![range(0, u32::MAX)], 4),       // hostile end
        (vec![range(3, 2)], 4),              // inverted
        (vec![range(0, 2), range(2, 3)], 4), // shared endpoint
        (vec![range(0, 3), range(1, 2)], 4), // nested overlap
        (vec![range(2, 3), range(0, 1)], 4), // unsorted
        (vec![range(1, 1), range(1, 1)], 4), // duplicate
        (vec![range(0, 0)], 0),              // no chunks at all
    ] {
        assert!(
            validate_ranges(&ranges, total).is_err(),
            "{ranges:?} for {total} chunks must refuse"
        );
    }
    // Count bound: exactly the cap passes, one more refuses
    // even when every range is individually in bounds.
    let at_cap: Vec<ChunkRange> = (0..MAX_MISSING_RANGES)
        .map(|i| {
            let index = u32::try_from(i).expect("cap fits u32");
            range(index, index)
        })
        .collect();
    let total = u32::try_from(MAX_MISSING_RANGES).expect("cap fits u32");
    assert!(validate_ranges(&at_cap, total).is_ok());
    let mut over_cap = at_cap;
    over_cap.push(range(total, total));
    assert!(validate_ranges(&over_cap, total + 1).is_err());
}

#[test]
fn expand_ranges_expands_validated_ranges_exactly() {
    assert_eq!(expand_ranges(&[]).expect("empty"), Vec::<u32>::new());
    assert_eq!(expand_ranges(&[range(2, 2)]).expect("single"), vec![2]);
    let ranges = [range(0, 0), range(2, 4), range(7, 7)];
    assert!(validate_ranges(&ranges, 8).is_ok());
    assert_eq!(expand_ranges(&ranges).expect("valid"), vec![0, 2, 3, 4, 7]);
    // Coalescing the expansion returns the canonical ranges.
    assert_eq!(
        coalesce_indexes(&expand_ranges(&ranges).expect("valid")),
        ranges
    );
    // Bounded + shape-validated here, not trusted from the
    // caller: hostile/inverted/overlapping sets refuse
    // instead of materialising billions of indexes.
    for bad in [
        vec![range(0, u32::MAX)],
        vec![range(0, 4_000_000)],
        vec![range(3, 2)],
        vec![range(0, 2), range(2, 3)],
        vec![range(4, 5), range(0, 1)],
    ] {
        assert!(expand_ranges(&bad).is_err(), "{bad:?} must refuse");
    }
    // Exactly at the cap still expands.
    assert_eq!(
        expand_ranges(&[range(0, 3_999_999)]).expect("at cap").len(),
        4_000_000
    );
}

#[test]
fn coalesce_indexes_handles_u32_max_without_overflow() {
    assert_eq!(coalesce_indexes(&[]), Vec::<ChunkRange>::new());
    assert_eq!(coalesce_indexes(&[5]), vec![range(5, 5)]);
    assert_eq!(
        coalesce_indexes(&[0, 1, 3, 4, 5, 9]),
        vec![range(0, 1), range(3, 5), range(9, 9)]
    );
    // The top of the index space coalesces exactly.
    assert_eq!(
        coalesce_indexes(&[u32::MAX]),
        vec![range(u32::MAX, u32::MAX)]
    );
    assert_eq!(
        coalesce_indexes(&[u32::MAX - 1, u32::MAX]),
        vec![range(u32::MAX - 1, u32::MAX)]
    );
    // Regression: an index after `u32::MAX` (duplicate or
    // unsorted input) must not overflow `end + 1` — a panic
    // here is a peer-triggerable crash. Duplicate semantics
    // are unspecified, so pin only no-panic plus shape.
    let duplicated = coalesce_indexes(&[u32::MAX, u32::MAX]);
    assert!(!duplicated.is_empty() && duplicated.len() <= 2);
    assert!(duplicated.iter().all(|r| *r == range(u32::MAX, u32::MAX)));
    assert_eq!(
        coalesce_indexes(&[u32::MAX, 0]),
        vec![range(u32::MAX, u32::MAX), range(0, 0)]
    );
    let tail = coalesce_indexes(&[u32::MAX - 1, u32::MAX, u32::MAX]);
    assert!(tail.iter().all(|r| r.start <= r.end));
}

#[test]
fn transfer_planner_partitions_missing_exactly_once_and_balances() {
    let missing = [range(0, 9)];
    let holders = [
        HolderRanges {
            holder: "a".to_string(),
            held: vec![range(0, 9)],
        },
        HolderRanges {
            holder: "b".to_string(),
            held: vec![range(0, 9)],
        },
        HolderRanges {
            holder: "empty".to_string(),
            held: Vec::new(),
        },
    ];
    let (assignments, uncovered) = plan_transfer_multi_source(&missing, &holders);
    assert_eq!(
        uncovered,
        [] as [aether_messaging::transfer_control::ChunkRange; 0]
    );
    // The holder with nothing is omitted; the two full
    // holders share the work evenly (least-loaded first).
    assert_eq!(assignments.len(), 2);
    let counts: Vec<usize> = assignments
        .iter()
        .map(|a| expand_ranges(&a.ranges).expect("planned").len())
        .collect();
    assert!(counts.iter().max().expect("counts") - counts.iter().min().expect("counts") <= 1);
    let mut all: Vec<u32> = assignments
        .iter()
        .flat_map(|a| expand_ranges(&a.ranges).expect("planned"))
        .collect();
    all.sort_unstable();
    assert_eq!(all, (0..=9).collect::<Vec<u32>>());
    // No holders: everything is uncovered, coalesced.
    let (assignments, uncovered) = plan_transfer_multi_source(&missing, &[]);
    assert_eq!(
        assignments,
        [] as [aether_messaging::transfer_control::HolderAssignment; 0]
    );
    assert_eq!(uncovered, missing);
    // Nothing missing: no assignments, nothing uncovered,
    // even with holders present.
    let (assignments, uncovered) = plan_transfer_multi_source(&[], &holders);
    assert!(assignments.is_empty() && uncovered.is_empty());
    // A holder is only assigned chunks inside both the
    // missing set and its advertised ranges; the rest is
    // reported uncovered, never silently dropped.
    let partial = [HolderRanges {
        holder: "a".to_string(),
        held: vec![range(2, 3), range(50, 60)],
    }];
    let (assignments, uncovered) = plan_transfer_multi_source(&missing, &partial);
    assert_eq!(assignments.len(), 1);
    assert_eq!(
        expand_ranges(&assignments[0].ranges).expect("planned"),
        vec![2, 3]
    );
    assert_eq!(uncovered, vec![range(0, 1), range(4, 9)]);
    // A hostile over-cap range set is left uncovered for
    // the author path instead of expanding unboundedly.
    let hostile = [range(0, u32::MAX)];
    let hostile_holder = [HolderRanges {
        holder: "a".to_string(),
        held: vec![range(0, u32::MAX)],
    }];
    let (assignments, uncovered) = plan_transfer_multi_source(&hostile, &hostile_holder);
    assert_eq!(
        assignments,
        [] as [aether_messaging::transfer_control::HolderAssignment; 0]
    );
    assert_eq!(uncovered, hostile);
}

#[test]
fn content_planner_refuses_duplicate_zero_weight_mismatched_and_bad_spans() {
    let local = ChunkBitmap::empty(8);
    let holder = |id: &str| HolderSource::new(id, ChunkBitmap::full(8));
    assert!(plan_content_multi_source(&local, &[holder("a"), holder("a")]).is_err());
    assert!(plan_content_multi_source(&local, &[holder("a").with_weight(0)]).is_err());
    let mismatched = HolderSource::new("a", ChunkBitmap::full(7));
    assert!(plan_content_multi_source(&local, &[mismatched]).is_err());
    // Explicit missing spans are validated like resume
    // ranges: out-of-bounds, inverted, overlapping and
    // unsorted spans all refuse.
    let span = |start: u32, end_inclusive: u32| ChunkSpan {
        start,
        end_inclusive,
    };
    for spans in [
        vec![span(0, 8)],
        vec![span(0, u32::MAX)],
        vec![span(3, 2)],
        vec![span(0, 2), span(2, 3)],
        vec![span(4, 5), span(0, 1)],
    ] {
        assert!(
            plan_for_missing_spans(8, &spans, &[holder("a")]).is_err(),
            "{spans:?} must refuse"
        );
    }
    assert_eq!(ChunkSpan::new(3, 2), None);
    assert!(ChunkSpan::new(u32::MAX, u32::MAX).is_some());
}

#[test]
fn content_planner_respects_caps_and_partitions_missing() {
    let local = ChunkBitmap::empty(12);
    // Caps are hard: the capped holder stops at its cap and
    // the remainder goes to the other holder or stays
    // explicitly unassigned.
    let capped = HolderSource::new("a", ChunkBitmap::full(12)).with_max_chunks(2);
    let open = HolderSource::new("b", ChunkBitmap::full(12));
    let plan =
        plan_content_multi_source(&local, &[capped.clone(), open]).expect("capped plan is valid");
    assert!(plan.is_fully_covered());
    assert_eq!(plan.missing_chunks, 12);
    assert_eq!(plan.assigned_chunks, 12);
    let a = plan
        .assignments
        .iter()
        .find(|assignment| assignment.holder_id == "a")
        .expect("holder a has work");
    assert!(a.chunk_count <= 2);
    let both_capped = [
        capped,
        HolderSource::new("b", ChunkBitmap::full(12)).with_max_chunks(3),
    ];
    let plan = plan_content_multi_source(&local, &both_capped).expect("plan is valid");
    assert!(!plan.is_fully_covered());
    assert_eq!(plan.assigned_chunks, 5);
    let unassigned: u32 = plan
        .unassigned_spans
        .iter()
        .map(|span| span.end_inclusive - span.start + 1)
        .sum();
    assert_eq!(plan.assigned_chunks + unassigned, plan.missing_chunks);
    // Every missing chunk is assigned exactly once or
    // unassigned, and only to a holder that advertised it.
    let holders = [
        HolderSource::new("a", ChunkBitmap::from_bools(&[true; 12])),
        HolderSource::new(
            "b",
            ChunkBitmap::from_bools(&[
                true, true, true, true, true, true, false, false, false, false, false, false,
            ]),
        ),
    ];
    let plan = plan_content_multi_source(&local, &holders).expect("plan is valid");
    let mut seen: Vec<u32> = Vec::new();
    for assignment in &plan.assignments {
        let source = holders
            .iter()
            .find(|h| h.holder_id == assignment.holder_id)
            .expect("assignment names a holder");
        for span in &assignment.spans {
            for index in span.start..=span.end_inclusive {
                assert!(source.have.get(index), "holder must advertise {index}");
                seen.push(index);
            }
        }
    }
    seen.sort_unstable();
    assert_eq!(seen, (0..12).collect::<Vec<u32>>());
    // No holders: all missing is unassigned, none invented.
    let plan = plan_content_multi_source(&local, &[]).expect("empty plan is valid");
    assert_eq!(plan.assigned_chunks, 0);
    assert_eq!(plan.missing_chunks, 12);
    assert!(!plan.is_fully_covered());
    // Nothing missing locally: an empty, fully-covered plan.
    let plan = plan_content_multi_source(&ChunkBitmap::full(12), &holders)
        .expect("full-local plan is valid");
    assert_eq!(plan.missing_chunks, 0);
    assert_eq!(
        plan.assignments,
        [] as [aether_messaging::content_index::HolderAssignment; 0]
    );
    assert!(plan.is_fully_covered());
}

#[test]
fn content_planner_is_deterministic_and_weight_aware() {
    let local = ChunkBitmap::empty(12);
    let holders = [
        HolderSource::new("b", ChunkBitmap::full(12)),
        HolderSource::new("a", ChunkBitmap::full(12)),
    ];
    let forward = plan_content_multi_source(&local, &holders).expect("plan is valid");
    let mut reversed = holders.clone();
    reversed.reverse();
    let backward = plan_content_multi_source(&local, &reversed).expect("plan is valid");
    assert_eq!(forward, backward);
    // Equal holders split evenly.
    let counts: Vec<u32> = forward
        .assignments
        .iter()
        .map(|assignment| assignment.chunk_count)
        .collect();
    assert_eq!(counts.len(), 2);
    assert!(counts[0].abs_diff(counts[1]) <= 1);
    // A heavier holder is given more work than a light one.
    let weighted = [
        HolderSource::new("heavy", ChunkBitmap::full(12)).with_weight(3),
        HolderSource::new("light", ChunkBitmap::full(12)).with_weight(1),
    ];
    let plan = plan_content_multi_source(&local, &weighted).expect("plan is valid");
    let count = |id: &str| {
        plan.assignments
            .iter()
            .find(|assignment| assignment.holder_id == id)
            .map_or(0, |assignment| assignment.chunk_count)
    };
    assert!(count("heavy") > count("light"));
    assert_eq!(count("heavy") + count("light"), 12);
}
