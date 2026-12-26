//! DHT rendezvous announce/lookup for online peers — the
//! network half of [`crate::prekeys`].
//!
//! [`crate::prekeys`] derives rotating per-epoch, per-purpose
//! rendezvous infohashes and builds signed prekey bundles. What
//! goes on the DHT is only **rendezvous announcements** (BEP 5
//! `announce_peer`): "the peer who owns this epoch's infohash is
//! dialable at this IP:port, now." Contacts derive the same
//! infohash from the fingerprint (or, preferably, a
//! contact-shared secret) and `get_peers` it. See
//! [`announce_rendezvous`] / [`lookup_rendezvous`] and their
//! secret flavours.
//!
//! This module is rendezvous only. The signed-only identity
//! record + sealed first-contact deposit that let a CGNAT pair
//! bootstrap without a dial live in `crate::first_contact_dht`
//! (2026-12-21, superseding the 2026-12-19 online-only rule for
//! that record); a full one-time-prekey bundle still travels
//! only over the direct connection rendezvous enables. Either
//! way the initiator verifies bundle signature, expected
//! fingerprint and freshness before encapsulating.
//!
//! # Privacy, stated plainly
//!
//! - Anyone who learns the fingerprint can derive every epoch's
//!   infohash and watch for announcements (confirmation attack,
//!   as in [`crate::prekeys`]). The secret-flavour rendezvous
//!   removes that: even knowing the fingerprint is not enough.
//! - Announcing reveals the announcing IP:port to storing DHT
//!   nodes and to anyone querying that infohash. Rotation limits
//!   cross-epoch/purpose linkability for everyone else; it does
//!   not hide the IP from the nodes serving the query, and
//!   lookups reveal interest in a target to nodes near it.
//!   Inherent to mainline DHT.
//! - `get_peers` candidates are unauthenticated (anyone can
//!   announce under any infohash — DHT poisoning). Dial them,
//!   then verify endpoint id + identity fingerprint in the
//!   handshake before trusting or sending anything.
//! - Nothing here runs unless the caller builds a
//!   [`RendezvousDht`]; with DHT discovery off in Settings the
//!   app must not build one, and no announcement is made.

use std::net::Ipv4Addr;
use std::time::Duration;

use aether_p2p::{RendezvousDht, RendezvousLookup};

use crate::prekeys::{
    INFOHASH_LEN, PrekeyError, RENDEZVOUS_EPOCH_MILLIS, RendezvousPurpose, announce_infohashes,
    lookup_infohashes, secret_announce_infohashes, secret_lookup_infohashes,
};

/// How often a rendezvous announcement should be
/// refreshed while online, at most: DHT nodes churn and stored
/// announcements expire, and the epoch infohash rotates every 6 h
/// ([`RENDEZVOUS_EPOCH_MILLIS`]). Five minutes, not fifteen:
/// the announcement *is* presence for a contact resolving us
/// cold, and a NAT remap / storing-node churn inside a
/// 15-minute window left that contact dialling a dead
/// candidate (or finding nobody) while we were online the
/// whole time. An announce is a handful of small UDP
/// queries; the battery policy may still stretch it (Saver/
/// Critical keep the 30-minute invariant). See
/// [`rendezvous_reannounce_delay_millis`].
pub const RENDEZVOUS_REANNOUNCE_MILLIS: u64 = 5 * 60 * 1000;

/// Errors from DHT rendezvous operations.
#[derive(Debug, thiserror::Error)]
pub enum PrekeyDhtError {
    /// Rendezvous derivation/validation failed.
    #[error(transparent)]
    Prekey(#[from] PrekeyError),
    /// The DHT operation itself failed (no nodes reachable, …).
    /// The string is the transport's honest reason.
    #[error("DHT rendezvous failed: {0}")]
    Transport(String),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, PrekeyDhtError>;

impl From<aether_p2p::P2pError> for PrekeyDhtError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

/// Announce rendezvous presence for `fingerprint_hex` under the
/// current epoch's infohash for `purpose` (plus next epoch near
/// the boundary). `port` is the dialable endpoint UDP port.
/// Returns the epochs announced.
///
/// # Errors
///
/// [`PrekeyError::Invalid`] on a bad fingerprint;
/// [`PrekeyDhtError::Transport`] if an announce query fails.
pub async fn announce_rendezvous(
    dht: &RendezvousDht,
    fingerprint_hex: &str,
    purpose: RendezvousPurpose,
    port: u16,
    now_millis: u64,
) -> Result<Vec<u64>> {
    // dial-p0: bound port only, no proven v6 listener
    // on this path; see candidates variant.
    announce_rendezvous_candidates(dht, fingerprint_hex, purpose, port, None, None, now_millis)
        .await
}

/// dial-p0: announce bound/canonical + mapped candidates
/// only (never a STUN sample port). IPv6 announces only
/// a proven v6 listener port, never an assumed one.
///
/// # Errors
///
/// [`PrekeyError::Invalid`] on a bad fingerprint;
/// [`PrekeyDhtError::Transport`] if an announce query fails.
pub async fn announce_rendezvous_candidates(
    dht: &RendezvousDht,
    fingerprint_hex: &str,
    purpose: RendezvousPurpose,
    bound_port: u16,
    mapped_addr: Option<std::net::SocketAddr>,
    v6_bound_port: Option<u16>,
    now_millis: u64,
) -> Result<Vec<u64>> {
    let mut epochs = Vec::new();
    for (epoch, infohash) in announce_infohashes(fingerprint_hex, now_millis, purpose)? {
        // The current epoch (first) must store; a next-epoch
        // early announce failing inside the 10-minute window
        // must not report the whole announce failed when
        // contacts resolving the current epoch already find
        // us — the boundary-forced cycle re-announces the new
        // epoch as current minutes later. The returned epoch
        // list stays honest about what actually stored.
        match dht
            .announce_candidates(infohash, bound_port, mapped_addr, v6_bound_port)
            .await
        {
            // dial-p0
            Ok(()) => epochs.push(epoch),
            Err(e) if epochs.is_empty() => return Err(e.into()),
            Err(_) => break,
        }
    }
    Ok(epochs)
}

/// Secret flavour of [`announce_rendezvous`]: infohashes derived
/// from a contact-shared secret, unfindable from the fingerprint
/// alone.
///
/// # Errors
///
/// [`PrekeyDhtError::Transport`] if an announce query fails.
pub async fn announce_secret_rendezvous(
    dht: &RendezvousDht,
    shared_secret: &[u8],
    purpose: RendezvousPurpose,
    port: u16,
    now_millis: u64,
) -> Result<Vec<u64>> {
    let mut epochs = Vec::new();
    for (epoch, infohash) in secret_announce_infohashes(shared_secret, now_millis, purpose) {
        // Same partial-success rule as [`announce_rendezvous`]:
        // current epoch stored is success.
        match dht.announce(infohash, Some(port)).await {
            Ok(()) => epochs.push(epoch),
            Err(e) if epochs.is_empty() => return Err(e.into()),
            Err(_) => break,
        }
    }
    Ok(epochs)
}

/// Look up rendezvous candidates for a contact: previous/current/
/// next epoch infohashes for `purpose` under one `timeout`.
/// Candidates are unauthenticated — dial and verify identity in
/// the handshake (see module docs).
///
/// # Errors
///
/// [`PrekeyError::Invalid`] on a bad fingerprint.
pub async fn lookup_rendezvous(
    dht: &RendezvousDht,
    fingerprint_hex: &str,
    purpose: RendezvousPurpose,
    now_millis: u64,
    timeout: Duration,
) -> Result<RendezvousLookup> {
    let infohashes: Vec<[u8; INFOHASH_LEN]> =
        lookup_infohashes(fingerprint_hex, now_millis, purpose)?
            .into_iter()
            .map(|(_, infohash)| infohash)
            .collect();
    Ok(dht.lookup_peers_many(&infohashes, timeout).await)
}

/// Secret flavour of [`lookup_rendezvous`].
pub async fn lookup_secret_rendezvous(
    dht: &RendezvousDht,
    shared_secret: &[u8],
    purpose: RendezvousPurpose,
    now_millis: u64,
    timeout: Duration,
) -> RendezvousLookup {
    let infohashes: Vec<[u8; INFOHASH_LEN]> =
        secret_lookup_infohashes(shared_secret, now_millis, purpose)
            .into_iter()
            .map(|(_, infohash)| infohash)
            .collect();
    dht.lookup_peers_many(&infohashes, timeout).await
}

/// Delay before the next rendezvous re-announce while
/// online: at most [`RENDEZVOUS_REANNOUNCE_MILLIS`], sooner when
/// the epoch boundary (and its 10-minute early-announce window)
/// approaches, floored at 30 s so a boundary race cannot spin.
/// Pure, for the app's refresh timer.
#[must_use]
pub fn rendezvous_reannounce_delay_millis(now_millis: u64) -> u64 {
    let into_epoch = now_millis % RENDEZVOUS_EPOCH_MILLIS;
    let until_boundary = RENDEZVOUS_EPOCH_MILLIS - into_epoch;
    // Wake for the early-announce window (boundary - 10 min) if it
    // is still ahead; otherwise wake at the boundary itself.
    let early_window = 10 * 60 * 1000;
    let until_wake = if until_boundary > early_window {
        until_boundary - early_window
    } else {
        until_boundary
    };
    until_wake.clamp(30 * 1000, RENDEZVOUS_REANNOUNCE_MILLIS)
}

/// Whether an IPv4 candidate from rendezvous is a LAN address, for
/// dial ordering (same-WiFi candidates first, as in endpoint
/// ranking). Re-exported shape: callers sort candidates with this
/// before dialling.
#[must_use]
pub fn is_lan_candidate(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekeys::{rendezvous_infohash, secret_rendezvous_infohash};
    use aether_crypto::Identity;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn infohashes_rotate_per_epoch_and_purpose() {
        let owner = Identity::generate();
        let fingerprint = owner.fingerprint();
        let epoch = crate::prekeys::rendezvous_epoch(NOW);
        let prekey_now =
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::PrekeyBundle).unwrap();
        let prekey_next =
            rendezvous_infohash(&fingerprint, epoch + 1, RendezvousPurpose::PrekeyBundle).unwrap();
        assert_ne!(prekey_now, prekey_next);
        // Purpose separation: presence infohash != prekey infohash.
        let presence =
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::Presence).unwrap();
        assert_ne!(prekey_now, presence);
        // Secret infohash differs from fingerprint infohash, and
        // secret announce/lookup lists line up epoch-for-epoch.
        assert_ne!(
            secret_rendezvous_infohash(
                b"shared-secret-at-least-32-bytes!!",
                epoch,
                RendezvousPurpose::PrekeyBundle
            ),
            prekey_now
        );
        let secret = b"contact-shared-secret-32-bytes!!";
        let announce = secret_announce_infohashes(secret, NOW, RendezvousPurpose::Presence);
        let lookup = secret_lookup_infohashes(secret, NOW, RendezvousPurpose::Presence);
        for (epoch, infohash) in &announce {
            assert!(lookup.contains(&(*epoch, *infohash)));
        }
        // Fingerprint announce epochs are covered by lookup epochs.
        let announce = announce_infohashes(&fingerprint, NOW, RendezvousPurpose::Presence).unwrap();
        let lookup = lookup_infohashes(&fingerprint, NOW, RendezvousPurpose::Presence).unwrap();
        for entry in &announce {
            assert!(lookup.contains(entry));
        }
        // Freshest epoch first: stale previous-epoch candidates
        // must not outrank the current endpoint in dial order.
        let epochs: Vec<u64> = lookup.iter().map(|(epoch, _)| *epoch).collect();
        assert_eq!(epochs, vec![epoch, epoch + 1, epoch - 1]);
    }

    #[test]
    fn reannounce_delay_is_bounded_and_boundary_aware() {
        // Mid-epoch: the 15-minute cap.
        let epoch_start = NOW - (NOW % RENDEZVOUS_EPOCH_MILLIS);
        assert_eq!(
            rendezvous_reannounce_delay_millis(epoch_start + 60_000),
            RENDEZVOUS_REANNOUNCE_MILLIS
        );
        // 12 minutes before the boundary: wake in 2 minutes for
        // the early-announce window.
        let before_window = epoch_start + RENDEZVOUS_EPOCH_MILLIS - 12 * 60 * 1000;
        assert_eq!(
            rendezvous_reannounce_delay_millis(before_window),
            2 * 60 * 1000
        );
        // Inside the window, 5 minutes to boundary: wake then.
        let in_window = epoch_start + RENDEZVOUS_EPOCH_MILLIS - 5 * 60 * 1000;
        assert_eq!(rendezvous_reannounce_delay_millis(in_window), 5 * 60 * 1000);
        // Never spins, never sleeps past the cap.
        for offset in [0, 1, 999, RENDEZVOUS_EPOCH_MILLIS - 1] {
            let delay = rendezvous_reannounce_delay_millis(epoch_start + offset);
            assert!((30 * 1000..=RENDEZVOUS_REANNOUNCE_MILLIS).contains(&delay));
        }
    }
}
