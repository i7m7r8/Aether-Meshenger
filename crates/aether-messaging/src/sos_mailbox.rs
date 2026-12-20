//! SOS over the public DHT mailbox + storage-check seeding.
//!
//! Owner directive (2026-12-19, latest): an SOS must reach a
//! trusted-circle member who is offline now, with no server —
//! the sender deposits it on the public BitTorrent mainline
//! DHT, the recipient sees it the moment they come online,
//! even if the sender has gone offline by then, and the
//! storage-check helper (`dht_storage_check`) keeps the
//! deposit seeded: it verifies the records are still stored
//! and instantly re-uploads / re-seeds when a copy is lost or
//! expiry nears. Only peer-custody offline delivery is
//! removed; this DHT path is preserved.
//!
//! How it integrates: an SOS alert / cancel / ack / location
//! update is already a signed ratchet custom frame. For every
//! circle member the live mesh did not reach, the app deposits
//! that exact frame as a [`MailboxPayloadKind::SosFrame`]
//! payload in the member's pairwise DHT mailbox
//! (`dht_mailbox`): AEAD chunks + sealed manifest, BEP 44
//! records, tombstone ack on fetch. The recipient's normal
//! mailbox poll fetches it and hands the frame to the same SOS
//! handler the live mesh uses, so signature verification,
//! dedupe, flood bound, banner, notification and relay are
//! identical on both paths. The mailbox layer itself also
//! verifies each frame's signature/shape at deposit, at
//! fetch and before a location update may supersede a
//! deposit, so a forged frame never occupies a slot or
//! blocks a real update; binding the carried key to a
//! known contact/alert remains the handler's check. The
//! sender's maintenance round runs the keeper
//! (`ensure_seeded`) over the deposit until
//! the tombstone ack or the alert's own expiry, whichever
//! comes first.
//!
//! Location updates need one extra rule
//! ([`sos_location_update_identity`]): they are issued about
//! once a minute while an alert is live, but a recipient pair
//! has only a handful of manifest slots. Depositing every
//! update would fill the slots within minutes with stale
//! points and block the alert/message deposits behind them.
//! The deposit path therefore keeps at most one
//! location-update deposit per (alert, recipient): a newer
//! sequence supersedes the older (retired locally, its slot
//! reused so the DHT manifest is overwritten in place), and
//! an older sequence arriving after a newer deposit is
//! dropped, never seeded. The receiver's book orders by
//! sequence, so even a stale copy that survives on the DHT
//! can never roll the point back; an update that outruns its
//! alert is held pending and applied when the alert lands.
//!
//! Honest limits (inherited from `dht_mailbox`): BEP 44
//! retention is best-effort — storing nodes churn within
//! hours, so a sender who deposits and stays offline for
//! many hours can lose copies before the recipient returns;
//! the keeper only re-seeds while the sender's app is online
//! periodically. A deposit needs an established session with
//! the member (pairwise secret) and DHT discovery on; a
//! member with neither only gets the live mesh. The frame
//! itself is sealed under the pairwise secret, so storing
//! nodes see ciphertext sizes/timing/targets, never the
//! note or location. Payload size is uncapped (chained
//! segment manifests); a huge note is simply more chunks.

use crate::dht_mailbox::{MAX_MAILBOX_TTL_MILLIS, MailboxPayloadKind};
use crate::envelope::CustomFrame;
use crate::sos::{
    SOS_ACK_FRAME_KIND, SOS_ALERT_FRAME_KIND, SOS_CANCEL_FRAME_KIND,
    SOS_LOCATION_UPDATE_FRAME_KIND, SosAck, SosAlert, SosCancel, SosLocationUpdate,
};

/// Mailbox payload kind SOS deposits use.
pub const SOS_MAILBOX_KIND: MailboxPayloadKind = MailboxPayloadKind::SosFrame;

/// Whether a custom-frame kind is an SOS frame the mailbox
/// may carry. Anything else is refused at deposit and at
/// fetch, so the SOS path can never smuggle other frames.
#[must_use]
pub fn is_sos_frame_kind(kind: &str) -> bool {
    matches!(
        kind,
        SOS_ALERT_FRAME_KIND
            | SOS_CANCEL_FRAME_KIND
            | SOS_ACK_FRAME_KIND
            | SOS_LOCATION_UPDATE_FRAME_KIND
    )
}

/// Whether `peer_id` is a plausible endpoint id label.
fn valid_peer_id(peer_id: &str) -> bool {
    !peer_id.is_empty() && peer_id.len() <= 256 && !peer_id.chars().any(char::is_control)
}

/// Whether `frame` is a genuine SOS frame: known kind,
/// payload parses as that kind's record, shape/lifetime
/// sane, and the origin/acknowledger hybrid signature
/// verifies against the carried key. This is continuity
/// verification — binding the carried key to a known
/// contact and to a specific alert stays with the SOS
/// handler, exactly as on the live mesh — but it means
/// the mailbox never deposits, surfaces, or lets a
/// forged frame supersede a real deposit: a pair member
/// (or a relay) cannot mint an SOS alert/cancel/ack/
/// location update for someone else's identity, and an
/// unsigned or tampered frame occupies no slot.
fn verified_sos_frame(frame: &CustomFrame) -> bool {
    match frame.kind.as_str() {
        SOS_ALERT_FRAME_KIND => SosAlert::from_custom_frame(frame)
            .ok()
            .flatten()
            .is_some_and(|alert| {
                !alert.alert_id.is_nil()
                    && valid_peer_id(&alert.origin_peer_id)
                    && alert.origin_name.len() <= 4096
                    && !alert.origin_name.chars().any(char::is_control)
                    // Shape + lifetime at issue time: location
                    // bounds and the maximum alert lifetime,
                    // without needing the receiver's clock.
                    && alert.validate(alert.issued_millis).is_ok()
                    && alert.verify(None).is_ok()
            }),
        SOS_CANCEL_FRAME_KIND => SosCancel::from_custom_frame(frame)
            .ok()
            .flatten()
            .is_some_and(|cancel| {
                !cancel.alert_id.is_nil()
                    && valid_peer_id(&cancel.origin_peer_id)
                    && cancel.verify().is_ok()
            }),
        SOS_ACK_FRAME_KIND => SosAck::from_custom_frame(frame)
            .ok()
            .flatten()
            .is_some_and(|ack| {
                !ack.alert_id.is_nil()
                    && valid_peer_id(&ack.from_peer_id)
                    && valid_peer_id(&ack.target_peer_id)
                    && ack.from_name.len() <= 4096
                    && !ack.from_name.chars().any(char::is_control)
                    && ack.verify(None).is_ok()
            }),
        SOS_LOCATION_UPDATE_FRAME_KIND => SosLocationUpdate::from_custom_frame(frame)
            .ok()
            .flatten()
            .is_some_and(|update| {
                !update.alert_id.is_nil()
                    && update.validate(update.issued_millis).is_ok()
                    && update.verify(None).is_ok()
            }),
        _ => false,
    }
}

/// Encode an SOS custom frame as a mailbox payload.
/// `None` when the frame is not a verified SOS frame
/// (see [`verified_sos_frame`]).
#[must_use]
pub fn sos_mailbox_payload(frame: &CustomFrame) -> Option<Vec<u8>> {
    if !verified_sos_frame(frame) {
        return None;
    }
    serde_json::to_vec(frame).ok()
}

/// Decode a fetched mailbox payload back into the SOS
/// custom frame. `None` for malformed bytes, a non-SOS
/// kind, or a frame whose signature/shape does not
/// verify — never surfaced to the SOS handler.
#[must_use]
pub fn parse_sos_mailbox_payload(payload: &[u8]) -> Option<CustomFrame> {
    let frame: CustomFrame = serde_json::from_slice(payload).ok()?;
    verified_sos_frame(&frame).then_some(frame)
}

/// Identity of a location-update frame for deposit
/// supersede: `(alert_id, sequence)`. `None` for any other
/// SOS frame, a malformed payload, or an update whose
/// signature does not verify — a forged update with a
/// huge sequence must never supersede (and thereby
/// block) the origin's real updates. See the module docs
/// for why at most one location-update deposit per
/// (alert, recipient) may occupy a manifest slot.
#[must_use]
pub fn sos_location_update_identity(frame: &CustomFrame) -> Option<(uuid::Uuid, u64)> {
    if frame.kind != SOS_LOCATION_UPDATE_FRAME_KIND {
        return None;
    }
    let update = SosLocationUpdate::from_custom_frame(frame).ok().flatten()?;
    if update.alert_id.is_nil()
        || update.sequence == 0
        || update.validate(update.issued_millis).is_err()
        || update.verify(None).is_err()
    {
        return None;
    }
    Some((update.alert_id, update.sequence))
}

/// Deposit TTL for an SOS expiring at `expires_millis`:
/// the alert's own remaining life, bounded by the mailbox
/// maximum. `None` when already expired — depositing a dead
/// SOS would only resurrect it on the recipient.
#[must_use]
pub fn sos_deposit_ttl_millis(expires_millis: u64, now_millis: u64) -> Option<u64> {
    let remaining = expires_millis.checked_sub(now_millis)?;
    (remaining > 0).then(|| remaining.min(MAX_MAILBOX_TTL_MILLIS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sos::{
        SOS_ACK_DEFAULT_HOPS, SOS_DEFAULT_HOPS, SOS_DEFAULT_TTL_MILLIS, SosKind, SosLocation,
    };
    use aether_crypto::Identity;

    const NOW: u64 = 1_800_000_000_000;

    fn alert(identity: &Identity) -> SosAlert {
        SosAlert::new_signed(
            identity,
            "peer-origin".into(),
            "Imran".into(),
            SosKind::Medical,
            "need help".into(),
            SosLocation::from_fix(23.8103, 90.4125, 12.0).ok(),
            NOW,
            SOS_DEFAULT_TTL_MILLIS,
            SOS_DEFAULT_HOPS,
        )
    }

    fn signed_frames(identity: &Identity, alert: &SosAlert) -> Vec<CustomFrame> {
        vec![
            alert.to_custom_frame().unwrap(),
            SosCancel::new_signed(identity, alert, NOW + 1_000, 3)
                .to_custom_frame()
                .unwrap(),
            SosAck::new_signed(
                identity,
                alert.alert_id,
                "peer-acker".into(),
                "Aku".into(),
                "peer-origin".into(),
                SOS_ACK_DEFAULT_HOPS,
                NOW + 5_000,
            )
            .to_custom_frame()
            .unwrap(),
            SosLocationUpdate::new_signed(
                identity,
                alert,
                5,
                SosLocation::from_fix(23.82, 90.42, 10.0).unwrap(),
                NOW + 60_000,
                NOW + 60_000,
                SOS_DEFAULT_HOPS,
            )
            .to_custom_frame()
            .unwrap(),
        ]
    }

    #[test]
    fn sos_frames_round_trip_through_mailbox_payload() {
        let identity = Identity::generate();
        let alert = alert(&identity);
        for frame in signed_frames(&identity, &alert) {
            let payload = sos_mailbox_payload(&frame).expect("sos payload");
            let back = parse_sos_mailbox_payload(&payload).expect("parsed");
            assert_eq!(back.kind, frame.kind);
            assert_eq!(back.payload_json, frame.payload_json);
        }
        assert_eq!(SOS_MAILBOX_KIND, MailboxPayloadKind::SosFrame);
    }

    #[test]
    fn non_sos_and_forged_frames_never_enter_or_leave_the_mailbox() {
        let identity = Identity::generate();
        let alert = alert(&identity);
        let typing = CustomFrame {
            kind: "typing_action".into(),
            payload_json: "{}".into(),
        };
        assert!(sos_mailbox_payload(&typing).is_none());
        let smuggled = serde_json::to_vec(&CustomFrame {
            kind: "presence".into(),
            payload_json: "{}".into(),
        })
        .unwrap();
        assert!(parse_sos_mailbox_payload(&smuggled).is_none());
        assert!(parse_sos_mailbox_payload(b"not json").is_none());
        assert!(parse_sos_mailbox_payload(&[]).is_none());
        // SOS kind but unsigned/garbage payload: refused
        // at both doors, never occupying a slot.
        let unsigned = CustomFrame {
            kind: SOS_ALERT_FRAME_KIND.into(),
            payload_json: "{\"alert_id\":\"x\"}".into(),
        };
        assert!(sos_mailbox_payload(&unsigned).is_none());
        assert!(parse_sos_mailbox_payload(&serde_json::to_vec(&unsigned).unwrap()).is_none());
        // Tampered after signing (note rewritten by a
        // relay): signature no longer verifies.
        let mut tampered = alert.clone();
        tampered.note = "all fine".into();
        let tampered_frame = tampered.to_custom_frame().unwrap();
        assert!(sos_mailbox_payload(&tampered_frame).is_none());
        assert!(parse_sos_mailbox_payload(&serde_json::to_vec(&tampered_frame).unwrap()).is_none());
        // A cancel signed by someone other than the origin
        // still verifies standalone (continuity), so the
        // mailbox carries it and the handler's
        // origin-binding check refuses it — but a cancel
        // with a stripped signature never travels.
        let mut stripped = SosCancel::new_signed(&identity, &alert, NOW + 1_000, 3);
        stripped.signature_hex.clear();
        assert!(sos_mailbox_payload(&stripped.to_custom_frame().unwrap()).is_none());
    }

    #[test]
    fn location_update_identity_only_for_verified_updates() {
        let identity = Identity::generate();
        let alert = alert(&identity);
        let update = SosLocationUpdate::new_signed(
            &identity,
            &alert,
            5,
            SosLocation::from_fix(23.82, 90.42, 10.0).unwrap(),
            NOW + 60_000,
            NOW + 60_000,
            SOS_DEFAULT_HOPS,
        );
        let frame = update.to_custom_frame().unwrap();
        assert_eq!(
            sos_location_update_identity(&frame),
            Some((alert.alert_id, 5))
        );
        // Alert frames never supersede anything.
        assert_eq!(
            sos_location_update_identity(&alert.to_custom_frame().unwrap()),
            None
        );
        // A forged huge-sequence update (tampered after
        // signing) must not supersede the real deposit.
        let mut forged = update.clone();
        forged.sequence = u64::MAX;
        assert_eq!(
            sos_location_update_identity(&forged.to_custom_frame().unwrap()),
            None
        );
        // Sequence 0 is the alert's own point, never an
        // update deposit identity.
        let zero = SosLocationUpdate::new_signed(
            &identity,
            &alert,
            0,
            SosLocation::from_fix(23.82, 90.42, 10.0).unwrap(),
            NOW + 60_000,
            NOW + 60_000,
            SOS_DEFAULT_HOPS,
        );
        assert_eq!(
            sos_location_update_identity(&zero.to_custom_frame().unwrap()),
            None
        );
        let malformed = CustomFrame {
            kind: SOS_LOCATION_UPDATE_FRAME_KIND.into(),
            payload_json: "{\"alert_id\":\"x\"}".into(),
        };
        assert_eq!(sos_location_update_identity(&malformed), None);
    }

    #[test]
    fn deposit_ttl_follows_alert_expiry() {
        let now = 1_800_000_000_000;
        assert_eq!(
            sos_deposit_ttl_millis(now + 2 * 60 * 60 * 1000, now),
            Some(2 * 60 * 60 * 1000)
        );
        assert_eq!(sos_deposit_ttl_millis(now, now), None);
        assert_eq!(sos_deposit_ttl_millis(now - 1, now), None);
        assert_eq!(
            sos_deposit_ttl_millis(now + 365 * 24 * 60 * 60 * 1000, now),
            Some(MAX_MAILBOX_TTL_MILLIS)
        );
    }
}
