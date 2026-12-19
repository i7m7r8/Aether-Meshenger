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
//! identical on both paths. The sender's maintenance round
//! runs the keeper (`ensure_seeded`) over the deposit until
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
    SOS_ACK_FRAME_KIND, SOS_ALERT_FRAME_KIND, SOS_CANCEL_FRAME_KIND, SOS_LOCATION_UPDATE_FRAME_KIND,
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

/// Encode an SOS custom frame as a mailbox payload.
/// `None` when the frame is not an SOS frame.
#[must_use]
pub fn sos_mailbox_payload(frame: &CustomFrame) -> Option<Vec<u8>> {
    if !is_sos_frame_kind(&frame.kind) {
        return None;
    }
    serde_json::to_vec(frame).ok()
}

/// Decode a fetched mailbox payload back into the SOS
/// custom frame. `None` for malformed bytes or a non-SOS
/// kind — never surfaced to the SOS handler.
#[must_use]
pub fn parse_sos_mailbox_payload(payload: &[u8]) -> Option<CustomFrame> {
    let frame: CustomFrame = serde_json::from_slice(payload).ok()?;
    is_sos_frame_kind(&frame.kind).then_some(frame)
}

/// Identity of a location-update frame for deposit
/// supersede: `(alert_id, sequence)`. `None` for any other
/// SOS frame or a malformed payload. See the module docs
/// for why at most one location-update deposit per
/// (alert, recipient) may occupy a manifest slot.
#[must_use]
pub fn sos_location_update_identity(frame: &CustomFrame) -> Option<(uuid::Uuid, u64)> {
    if frame.kind != SOS_LOCATION_UPDATE_FRAME_KIND {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Identity {
        alert_id: uuid::Uuid,
        sequence: u64,
    }
    let identity: Identity = serde_json::from_str(&frame.payload_json).ok()?;
    (identity.sequence > 0).then_some((identity.alert_id, identity.sequence))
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

    fn frame(kind: &str) -> CustomFrame {
        CustomFrame {
            kind: kind.to_string(),
            payload_json: "{\"alert_id\":\"x\"}".to_string(),
        }
    }

    #[test]
    fn sos_frames_round_trip_through_mailbox_payload() {
        for kind in [
            SOS_ALERT_FRAME_KIND,
            SOS_CANCEL_FRAME_KIND,
            SOS_ACK_FRAME_KIND,
            SOS_LOCATION_UPDATE_FRAME_KIND,
        ] {
            let payload = sos_mailbox_payload(&frame(kind)).expect("sos payload");
            let back = parse_sos_mailbox_payload(&payload).expect("parsed");
            assert_eq!(back.kind, kind);
            assert_eq!(back.payload_json, frame(kind).payload_json);
        }
        assert_eq!(SOS_MAILBOX_KIND, MailboxPayloadKind::SosFrame);
    }

    #[test]
    fn non_sos_frames_never_enter_or_leave_the_mailbox() {
        assert!(sos_mailbox_payload(&frame("typing_action")).is_none());
        let smuggled = serde_json::to_vec(&frame("presence")).unwrap();
        assert!(parse_sos_mailbox_payload(&smuggled).is_none());
        assert!(parse_sos_mailbox_payload(b"not json").is_none());
        assert!(parse_sos_mailbox_payload(&[]).is_none());
    }

    #[test]
    fn location_update_identity_only_for_updates() {
        let alert_id = uuid::Uuid::from_u128(7);
        let update = CustomFrame {
            kind: SOS_LOCATION_UPDATE_FRAME_KIND.to_string(),
            payload_json: format!("{{\"alert_id\":\"{alert_id}\",\"sequence\":5}}"),
        };
        assert_eq!(sos_location_update_identity(&update), Some((alert_id, 5)));
        // Alert frames never supersede anything.
        assert_eq!(
            sos_location_update_identity(&frame(SOS_ALERT_FRAME_KIND)),
            None
        );
        // Sequence 0 is the alert's own point, never an
        // update deposit identity.
        let zero = CustomFrame {
            kind: SOS_LOCATION_UPDATE_FRAME_KIND.to_string(),
            payload_json: format!("{{\"alert_id\":\"{alert_id}\",\"sequence\":0}}"),
        };
        assert_eq!(sos_location_update_identity(&zero), None);
        let malformed = frame(SOS_LOCATION_UPDATE_FRAME_KIND);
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
