//! DHT publish/lookup for rotating rendezvous and signed-prekey
//! advertisements — the network half of [`crate::prekeys`].
//!
//! [`crate::prekeys`] derives rotating per-epoch, per-purpose
//! rendezvous infohashes and builds signed prekey bundles, but a
//! bundle (~32 KiB with one-time prekeys, ~5 KiB signed-only) does
//! not fit a BEP 44 mutable item (~1000 bytes), and this module
//! does not pretend otherwise. What goes on the DHT is:
//!
//! 1. **Rendezvous announcements** (BEP 5 `announce_peer`): "the
//!    peer who owns this epoch's infohash is dialable at this
//!    IP:port." Contacts derive the same infohash from the
//!    fingerprint (or, preferably, a contact-shared secret) and
//!    `get_peers` it. See [`announce_rendezvous`] /
//!    [`lookup_rendezvous`] and their secret flavours.
//! 2. **A signed-prekey advertisement** (BEP 44 mutable item,
//!    61 bytes): the [`PrekeyBundle::commitment`] of the current
//!    signed-only bundle plus its signed-prekey id and validity
//!    window. The record is signed by the endpoint Ed25519 key
//!    (the endpoint id contacts already know from the invite) and
//!    stored under a salt that *is* this epoch's prekey-purpose
//!    rendezvous infohash, so the record's DHT target rotates
//!    every epoch instead of sitting at one permanent, watchable
//!    location. See [`publish_prekey_advertisement`] /
//!    [`lookup_prekey_advertisement`].
//!
//! The bundle itself then travels over the direct connection the
//! rendezvous enables (or sealed in a store-and-forward envelope),
//! and the initiator checks it against the advertisement with
//! [`PrekeyAdvertisement::matches_bundle`]: bundle signature,
//! expected fingerprint, freshness, and commitment must all agree
//! before encapsulating. The advertisement alone is never enough
//! to start a session — it carries no key material.
//!
//! # Privacy, stated plainly
//!
//! - The advertisement value contains **no fingerprint, no
//!   identity keys, and no display name** — only a bundle
//!   commitment hash and timestamps. A DHT node storing it learns
//!   that *some* endpoint key published a 61-byte record; linking
//!   it to a contact requires already knowing the endpoint id and
//!   fingerprint (to derive the rotating salt).
//! - That is also the limit: anyone who learns both the endpoint
//!   id and the fingerprint can derive every epoch's salt/infohash
//!   and watch for announcements (confirmation attack, as in
//!   [`crate::prekeys`]). The secret-flavour rendezvous removes
//!   that for presence/mailbox; the advertisement record cannot
//!   use it, because its BEP 44 key must be a public key the
//!   looker-upper knows — the endpoint id — and the salt must be
//!   derivable by any contact holding the invite.
//! - Announcing reveals the announcing IP:port to storing DHT
//!   nodes and to anyone querying that infohash. Rotation limits
//!   cross-epoch/purpose linkability for everyone else; it does
//!   not hide the IP from the nodes serving the query, and lookups
//!   reveal interest in a target to nodes near it. Inherent to
//!   mainline DHT.
//! - `get_peers` candidates are unauthenticated (anyone can
//!   announce under any infohash — DHT poisoning). Dial them, then
//!   verify endpoint id + identity fingerprint in the handshake
//!   before trusting or sending anything.
//! - Nothing here runs unless the caller builds a
//!   [`RendezvousDht`]; with DHT discovery off in Settings the app
//!   must not build one, and no announcement or record is made.

use std::net::Ipv4Addr;
use std::time::Duration;

use aether_p2p::{RecordLookup, RecordReceipt, RendezvousDht, RendezvousLookup};

use crate::prekeys::{
    INFOHASH_LEN, MAX_CLOCK_SKEW_MILLIS, MAX_SIGNED_PREKEY_VALIDITY_MILLIS, PrekeyBundle,
    PrekeyError, RENDEZVOUS_EPOCH_MILLIS, RendezvousPurpose, announce_infohashes,
    lookup_infohashes, rendezvous_infohash, secret_announce_infohashes, secret_lookup_infohashes,
    secret_rendezvous_infohash,
};

/// Wire version of a [`PrekeyAdvertisement`].
pub const PREKEY_ADVERTISEMENT_VERSION: u8 = 1;
/// How often a rendezvous announcement / advertisement should be
/// refreshed while online, at most: DHT nodes churn and stored
/// announcements expire, and the epoch infohash rotates every 6 h
/// ([`RENDEZVOUS_EPOCH_MILLIS`]). See
/// [`rendezvous_reannounce_delay_millis`].
pub const RENDEZVOUS_REANNOUNCE_MILLIS: u64 = 15 * 60 * 1000;

const ADVERTISEMENT_MAGIC: &[u8; 6] = b"AEPA01";
/// magic(6) + version(1) + commitment(32) + `signed_prekey_id(4)` +
/// created(8) + expires(8) + `one_time_available(1)` + reserved(1).
const ADVERTISEMENT_LEN: usize = 6 + 1 + 32 + 4 + 8 + 8 + 1 + 1;

/// Errors from DHT rendezvous / advertisement operations.
#[derive(Debug, thiserror::Error)]
pub enum PrekeyDhtError {
    /// Bundle/advertisement validation failed.
    #[error(transparent)]
    Prekey(#[from] PrekeyError),
    /// The DHT operation itself failed (no nodes reachable, …).
    /// The string is the transport's honest reason.
    #[error("DHT rendezvous failed: {0}")]
    Transport(String),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, PrekeyDhtError>;

fn invalid(message: impl Into<String>) -> PrekeyDhtError {
    PrekeyDhtError::Prekey(PrekeyError::Invalid(message.into()))
}

impl From<aether_p2p::P2pError> for PrekeyDhtError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

/// The small signed-prekey advertisement published on the DHT:
/// a commitment to the current signed-only bundle, never key
/// material. See the module docs for the trust chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrekeyAdvertisement {
    /// Wire version ([`PREKEY_ADVERTISEMENT_VERSION`]).
    pub version: u8,
    /// [`PrekeyBundle::commitment`] of the advertised bundle.
    pub bundle_commitment: [u8; 32],
    /// Id of the bundle's signed prekey.
    pub signed_prekey_id: u32,
    /// Signed-prekey creation time (Unix millis).
    pub created_at_millis: u64,
    /// Signed-prekey expiry (Unix millis); after this, refuse.
    pub expires_at_millis: u64,
    /// Whether the owner currently holds one-time prekeys to hand
    /// out on request. A hint only — the per-requester bundle the
    /// owner actually sends is what counts, and a signed-only
    /// initiation stays flagged either way.
    pub one_time_available: bool,
}

impl PrekeyAdvertisement {
    /// Build the advertisement for a **signed-only** bundle.
    /// Bundles carrying allocated one-time prekeys are refused:
    /// they are per-requester, and advertising one's commitment
    /// publicly would either waste the allocation or invite two
    /// initiators onto the same one-time prekey.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::Invalid`] if the bundle carries one-time
    /// prekeys or a zero signed-prekey id.
    pub fn from_bundle(bundle: &PrekeyBundle, one_time_available: bool) -> Result<Self> {
        if !bundle.one_time_prekeys.is_empty() {
            return Err(invalid(
                "advertise a signed-only bundle; one-time bundles are per-requester",
            ));
        }
        if bundle.signed_prekey.id == 0 {
            return Err(invalid("zero signed prekey id"));
        }
        Ok(Self {
            version: PREKEY_ADVERTISEMENT_VERSION,
            bundle_commitment: bundle.commitment(),
            signed_prekey_id: bundle.signed_prekey.id,
            created_at_millis: bundle.signed_prekey.created_at_millis,
            expires_at_millis: bundle.signed_prekey.expires_at_millis,
            one_time_available,
        })
    }

    /// Serialise to the 61-byte BEP 44 record value.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ADVERTISEMENT_LEN);
        out.extend_from_slice(ADVERTISEMENT_MAGIC);
        out.push(self.version);
        out.extend_from_slice(&self.bundle_commitment);
        out.extend_from_slice(&self.signed_prekey_id.to_be_bytes());
        out.extend_from_slice(&self.created_at_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_at_millis.to_be_bytes());
        out.push(u8::from(self.one_time_available));
        out.push(0); // reserved, must stay zero in v1
        out
    }

    /// Parse a record value strictly: exact length, magic, and
    /// version. Structural only — call [`Self::validate`] before
    /// trusting the timestamps.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::Invalid`] on any malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ADVERTISEMENT_LEN {
            return Err(invalid(format!(
                "prekey advertisement is {} bytes, expected {ADVERTISEMENT_LEN}",
                bytes.len()
            )));
        }
        if &bytes[..6] != ADVERTISEMENT_MAGIC {
            return Err(invalid("bad prekey advertisement magic"));
        }
        let version = bytes[6];
        if version != PREKEY_ADVERTISEMENT_VERSION {
            return Err(invalid(format!(
                "unsupported prekey advertisement version {version}"
            )));
        }
        let mut bundle_commitment = [0u8; 32];
        bundle_commitment.copy_from_slice(&bytes[7..39]);
        let signed_prekey_id = u32::from_be_bytes(bytes[39..43].try_into().unwrap_or([0; 4]));
        let created_at_millis = u64::from_be_bytes(bytes[43..51].try_into().unwrap_or([0; 8]));
        let expires_at_millis = u64::from_be_bytes(bytes[51..59].try_into().unwrap_or([0; 8]));
        let one_time_available = match bytes[59] {
            0 => false,
            1 => true,
            other => {
                return Err(invalid(format!(
                    "bad one-time-available flag {other} in prekey advertisement"
                )));
            }
        };
        // Byte 60 is reserved and must be zero, so a future
        // version cannot be silently misread by this parser.
        if bytes[60] != 0 {
            return Err(invalid("reserved byte set in prekey advertisement"));
        }
        Ok(Self {
            version,
            bundle_commitment,
            signed_prekey_id,
            created_at_millis,
            expires_at_millis,
            one_time_available,
        })
    }

    /// Freshness and sanity of the advertised validity window,
    /// mirroring bundle verification: not expired, not from the
    /// future beyond clock skew, validity not over-long, id
    /// nonzero.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::ExpiredBundle`] for a stale/not-yet-valid
    /// window, [`PrekeyError::Invalid`] for structural problems.
    pub fn validate(&self, now_millis: u64) -> Result<()> {
        if self.signed_prekey_id == 0 {
            return Err(invalid("zero signed prekey id in advertisement"));
        }
        if self.expires_at_millis <= self.created_at_millis {
            return Err(invalid("advertised signed prekey expires before creation"));
        }
        if self.expires_at_millis - self.created_at_millis > MAX_SIGNED_PREKEY_VALIDITY_MILLIS {
            return Err(invalid("advertised signed prekey validity exceeds maximum"));
        }
        if self.created_at_millis > now_millis.saturating_add(MAX_CLOCK_SKEW_MILLIS) {
            return Err(PrekeyDhtError::Prekey(PrekeyError::ExpiredBundle));
        }
        if now_millis >= self.expires_at_millis {
            return Err(PrekeyDhtError::Prekey(PrekeyError::ExpiredBundle));
        }
        Ok(())
    }

    /// The full trust check before encapsulating to a fetched
    /// bundle: the bundle verifies (signature, freshness, expected
    /// fingerprint) **and** is exactly the bundle this
    /// advertisement committed to (commitment, signed-prekey id,
    /// and validity window all agree).
    ///
    /// # Errors
    ///
    /// Whatever [`PrekeyBundle::verify`] returns, or
    /// [`PrekeyError::Invalid`] on commitment/metadata mismatch.
    pub fn matches_bundle(
        &self,
        bundle: &PrekeyBundle,
        now_millis: u64,
        expected_fingerprint: Option<&str>,
    ) -> Result<()> {
        self.validate(now_millis)?;
        bundle.verify(now_millis, expected_fingerprint)?;
        if bundle.commitment() != self.bundle_commitment {
            return Err(invalid(
                "fetched bundle does not match advertised commitment",
            ));
        }
        if bundle.signed_prekey.id != self.signed_prekey_id
            || bundle.signed_prekey.created_at_millis != self.created_at_millis
            || bundle.signed_prekey.expires_at_millis != self.expires_at_millis
        {
            return Err(invalid(
                "fetched bundle signed-prekey metadata does not match advertisement",
            ));
        }
        Ok(())
    }
}

/// BEP 44 salt for the prekey advertisement in `epoch`: this
/// epoch's prekey-purpose rendezvous infohash, so the record
/// target rotates with the epoch. See module docs.
///
/// # Errors
///
/// [`PrekeyError::Invalid`] if the fingerprint is not 64 hex.
pub fn prekey_record_salt(fingerprint_hex: &str, epoch: u64) -> Result<[u8; INFOHASH_LEN]> {
    Ok(rendezvous_infohash(
        fingerprint_hex,
        epoch,
        RendezvousPurpose::PrekeyBundle,
    )?)
}

/// Secret-flavour salt, for contacts sharing a secret. Note the
/// record key is still the public endpoint id; the secret salt
/// only hides *where* the record sits from fingerprint-only
/// observers.
#[must_use]
pub fn secret_prekey_record_salt(shared_secret: &[u8], epoch: u64) -> [u8; INFOHASH_LEN] {
    secret_rendezvous_infohash(shared_secret, epoch, RendezvousPurpose::PrekeyBundle)
}

/// Publish the signed-prekey advertisement for `bundle` on the
/// DHT, signed by `endpoint_secret` (the 32-byte endpoint secret
/// seed; its public half is the endpoint id). Published under the
/// current epoch's salt, plus the next epoch's when within 10
/// minutes of the boundary, so lookups never fall in a gap. The
/// BEP 44 seq is `now_millis`, monotonic across republishes while
/// the clock behaves; a rolled-back clock can make storing nodes
/// keep the older record until seq catches up, which the
/// advertisement's own expiry bounds.
///
/// Returns one `(epoch, receipt)` per epoch published. A receipt
/// with `stored_at == 0` stored nowhere — retry, do not report
/// success.
///
/// # Errors
///
/// [`PrekeyError::Invalid`] for a non-signed-only bundle or bad
/// fingerprint; [`PrekeyDhtError::Transport`] if a publish query
/// fails.
pub async fn publish_prekey_advertisement(
    dht: &RendezvousDht,
    endpoint_secret: &[u8; 32],
    bundle: &PrekeyBundle,
    one_time_available: bool,
    now_millis: u64,
) -> Result<Vec<(u64, RecordReceipt)>> {
    let advertisement = PrekeyAdvertisement::from_bundle(bundle, one_time_available)?;
    advertisement.validate(now_millis)?;
    let seq = i64::try_from(now_millis).unwrap_or(i64::MAX);
    let value = advertisement.to_bytes();
    let mut receipts = Vec::new();
    for (epoch, salt) in announce_infohashes(
        &bundle.fingerprint(),
        now_millis,
        RendezvousPurpose::PrekeyBundle,
    )? {
        let receipt = dht
            .publish_record(endpoint_secret, Some(&salt), &value, seq)
            .await?;
        receipts.push((epoch, receipt));
    }
    Ok(receipts)
}

/// Outcome of looking up a contact's prekey advertisement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdvertisementLookup {
    /// A fresh, valid advertisement, and the epoch whose salt it
    /// was found under. Still only a commitment — fetch the bundle
    /// and check [`PrekeyAdvertisement::matches_bundle`].
    Found {
        /// Epoch the record was published under.
        epoch: u64,
        /// The advertisement.
        advertisement: PrekeyAdvertisement,
        /// BEP 44 seq of the record version read.
        seq: i64,
    },
    /// The DHT answered for every epoch checked and no record
    /// exists (never published, or expired from storing nodes).
    NotFound,
    /// Records existed but none was a valid, fresh advertisement
    /// (expired, malformed, or future-dated). Distinct from
    /// `NotFound`: the peer published *something* unusable.
    Invalid(String),
    /// No epoch lookup completed in time; says nothing about
    /// whether an advertisement exists.
    TimedOut,
}

/// Pick the best advertisement from per-epoch record lookups:
/// valid + fresh wins, highest seq (then latest creation) first.
/// Pure, so the selection policy is unit-testable without a DHT.
#[must_use]
pub fn select_advertisement(
    candidates: Vec<(u64, RecordLookup)>,
    now_millis: u64,
) -> AdvertisementLookup {
    let mut best: Option<(u64, PrekeyAdvertisement, i64)> = None;
    let mut saw_invalid: Option<String> = None;
    let mut saw_not_found = false;
    let mut saw_timeout = false;
    for (epoch, lookup) in candidates {
        match lookup {
            RecordLookup::Found(record) => {
                match PrekeyAdvertisement::from_bytes(&record.value)
                    .and_then(|advert| advert.validate(now_millis).map(|()| advert))
                {
                    Ok(advertisement) => {
                        let better = best.as_ref().is_none_or(|(_, current, seq)| {
                            record.seq > *seq
                                || (record.seq == *seq
                                    && advertisement.created_at_millis > current.created_at_millis)
                        });
                        if better {
                            best = Some((epoch, advertisement, record.seq));
                        }
                    }
                    Err(e) => saw_invalid = Some(e.to_string()),
                }
            }
            RecordLookup::NotFound => saw_not_found = true,
            RecordLookup::TimedOut => saw_timeout = true,
        }
    }
    if let Some((epoch, advertisement, seq)) = best {
        AdvertisementLookup::Found {
            epoch,
            advertisement,
            seq,
        }
    } else if let Some(reason) = saw_invalid {
        AdvertisementLookup::Invalid(reason)
    } else if saw_not_found && !saw_timeout {
        AdvertisementLookup::NotFound
    } else {
        // Some epochs timed out and none answered with a record:
        // existence is unknown, and we say so.
        AdvertisementLookup::TimedOut
    }
}

/// Look up `endpoint_public`'s current prekey advertisement:
/// previous/current/next epoch salts concurrently under one
/// `timeout`, best valid record wins ([`select_advertisement`]).
/// `fingerprint_hex` is the contact's identity fingerprint from
/// the invite; without it the rotating salt cannot be derived and
/// the record is intentionally unfindable.
///
/// # Errors
///
/// [`PrekeyError::Invalid`] if the fingerprint is not 64 hex.
pub async fn lookup_prekey_advertisement(
    dht: &RendezvousDht,
    endpoint_public: &[u8; 32],
    fingerprint_hex: &str,
    now_millis: u64,
    timeout: Duration,
) -> Result<AdvertisementLookup> {
    let salts = lookup_infohashes(fingerprint_hex, now_millis, RendezvousPurpose::PrekeyBundle)?;
    let candidates = futures::future::join_all(salts.into_iter().map(|(epoch, salt)| async move {
        let lookup = dht
            .lookup_record(endpoint_public, Some(&salt), timeout)
            .await;
        (epoch, lookup)
    }))
    .await;
    Ok(select_advertisement(candidates, now_millis))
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
    let mut epochs = Vec::new();
    for (epoch, infohash) in announce_infohashes(fingerprint_hex, now_millis, purpose)? {
        dht.announce(infohash, Some(port)).await?;
        epochs.push(epoch);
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
        dht.announce(infohash, Some(port)).await?;
        epochs.push(epoch);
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

/// Delay before the next rendezvous re-announce/republish while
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
    use crate::prekeys::PrekeyStore;
    use aether_crypto::Identity;
    use aether_p2p::DhtRecord;

    const NOW: u64 = 1_800_000_000_000;

    fn signed_only_bundle() -> (Identity, PrekeyBundle) {
        let owner = Identity::generate();
        let store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle_signed_only(&owner).unwrap();
        (owner, bundle)
    }

    #[test]
    fn advertisement_round_trips_and_matches_bundle() {
        let (owner, bundle) = signed_only_bundle();
        let advert = PrekeyAdvertisement::from_bundle(&bundle, true).unwrap();
        assert_eq!(advert.to_bytes().len(), ADVERTISEMENT_LEN);
        // No identity material in the record value: the owner's
        // fingerprint bytes appear nowhere in it.
        let fingerprint = owner.fingerprint();
        assert!(
            !advert
                .to_bytes()
                .windows(8)
                .any(|w| fingerprint.as_bytes().windows(8).any(|f| f == w)),
            "advertisement leaks fingerprint material"
        );
        let parsed = PrekeyAdvertisement::from_bytes(&advert.to_bytes()).unwrap();
        assert_eq!(parsed, advert);
        parsed
            .matches_bundle(&bundle, NOW, Some(&owner.fingerprint()))
            .unwrap();
        // A different bundle (fresh identity) does not match.
        let (_, other_bundle) = signed_only_bundle();
        assert!(parsed.matches_bundle(&other_bundle, NOW, None).is_err());
    }

    #[test]
    fn advertisement_rejects_one_time_bundle_and_malformed_bytes() {
        let owner = Identity::generate();
        let mut store = PrekeyStore::new(&owner, NOW);
        let bundle = store.bundle(&owner, NOW, 3).unwrap();
        assert!(PrekeyAdvertisement::from_bundle(&bundle, true).is_err());

        let (_, bundle) = signed_only_bundle();
        let advert = PrekeyAdvertisement::from_bundle(&bundle, false).unwrap();
        let bytes = advert.to_bytes();
        assert!(PrekeyAdvertisement::from_bytes(&bytes[..40]).is_err());
        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 0xff;
        assert!(PrekeyAdvertisement::from_bytes(&bad_magic).is_err());
        let mut bad_flag = bytes.clone();
        bad_flag[59] = 7;
        assert!(PrekeyAdvertisement::from_bytes(&bad_flag).is_err());
        let mut reserved = bytes;
        reserved[60] = 1;
        assert!(PrekeyAdvertisement::from_bytes(&reserved).is_err());
    }

    #[test]
    fn advertisement_freshness_is_enforced() {
        let (_, bundle) = signed_only_bundle();
        let advert = PrekeyAdvertisement::from_bundle(&bundle, false).unwrap();
        advert.validate(NOW).unwrap();
        // Expired.
        assert!(advert.validate(advert.expires_at_millis).is_err());
        // Created implausibly far in the future.
        let mut future = advert;
        future.created_at_millis = NOW + MAX_CLOCK_SKEW_MILLIS + 1;
        future.expires_at_millis = future.created_at_millis + 1000;
        assert!(future.validate(NOW).is_err());
        // Over-long validity.
        let mut overlong = advert;
        overlong.expires_at_millis =
            overlong.created_at_millis + MAX_SIGNED_PREKEY_VALIDITY_MILLIS + 1;
        assert!(overlong.validate(NOW).is_err());
    }

    #[test]
    fn salts_rotate_per_epoch_and_purpose() {
        let (owner, _) = signed_only_bundle();
        let fingerprint = owner.fingerprint();
        let epoch = crate::prekeys::rendezvous_epoch(NOW);
        let salt_now = prekey_record_salt(&fingerprint, epoch).unwrap();
        let salt_next = prekey_record_salt(&fingerprint, epoch + 1).unwrap();
        assert_ne!(salt_now, salt_next);
        // Purpose separation: presence infohash != prekey salt.
        let presence =
            rendezvous_infohash(&fingerprint, epoch, RendezvousPurpose::Presence).unwrap();
        assert_ne!(salt_now, presence);
        // Secret salt differs from fingerprint salt, and secret
        // announce/lookup lists line up epoch-for-epoch.
        assert_ne!(secret_prekey_record_salt(b"shared", epoch), salt_now);
        let secret = b"contact-shared-secret";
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
    }

    #[test]
    fn select_advertisement_picks_newest_valid_and_reports_honestly() {
        let (_, bundle) = signed_only_bundle();
        let advert = PrekeyAdvertisement::from_bundle(&bundle, false).unwrap();
        let record = |seq: i64| {
            RecordLookup::Found(DhtRecord {
                value: advert.to_bytes(),
                seq,
            })
        };
        // Highest seq wins across epochs.
        let selected = select_advertisement(
            vec![
                (10, record(100)),
                (11, record(200)),
                (12, RecordLookup::NotFound),
            ],
            NOW,
        );
        assert_eq!(
            selected,
            AdvertisementLookup::Found {
                epoch: 11,
                advertisement: advert,
                seq: 200,
            }
        );
        // All answered, none exists.
        assert_eq!(
            select_advertisement(
                vec![(10, RecordLookup::NotFound), (11, RecordLookup::NotFound)],
                NOW
            ),
            AdvertisementLookup::NotFound
        );
        // A timeout with no answer is unknown, not "not found".
        assert_eq!(
            select_advertisement(
                vec![(10, RecordLookup::NotFound), (11, RecordLookup::TimedOut)],
                NOW
            ),
            AdvertisementLookup::TimedOut
        );
        // Malformed/expired records are Invalid, distinct from absent.
        let garbage = RecordLookup::Found(DhtRecord {
            value: vec![1, 2, 3],
            seq: 5,
        });
        assert!(matches!(
            select_advertisement(vec![(10, garbage)], NOW),
            AdvertisementLookup::Invalid(_)
        ));
        let expired = select_advertisement(vec![(10, record(100))], advert.expires_at_millis);
        assert!(matches!(expired, AdvertisementLookup::Invalid(_)));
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
