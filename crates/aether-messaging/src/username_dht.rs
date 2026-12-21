//! Everyone-mode username DHT publish/lookup lifecycle.
//!
//! A bare username (`imran.42`) can only resolve serverlessly if
//! something discoverable *from the username alone* points at the
//! owner. That is a BEP 44 mutable record in a slot whose signing
//! key is derived deterministically from the username, plus a
//! BEP 5 `announce_peer` under a username infohash so the owner
//! is dialable while online.
//!
//! Honest limits, stated plainly:
//! - The slot key is public knowledge (derived from the name), so
//!   **anyone can overwrite the slot** — there is no server to
//!   enforce uniqueness, and squatting/overwrite races are
//!   inherent. The claim inside is signed by the owner's endpoint
//!   Ed25519 key and carries the identity fingerprint, so a
//!   resolved claim is self-consistent, but it is *not* proof the
//!   claimer is who you meant. Callers must keep the contact
//!   unverified and surface the safety number for checking,
//!   exactly as with a first invite.
//! - PQ audit note: the inner claim signature is Ed25519-only
//!   (classical), and the outer BEP 44 slot signature is
//!   protocol-forced Ed25519 under a publicly derivable key, so
//!   neither authenticates against a quantum adversary — nor,
//!   for the slot, against anyone at all (squatting above). An
//!   inner hybrid signature cannot fix this inside one record:
//!   ML-DSA-65 signature (3309 B) + verifying key (1952 B) alone
//!   exceed the 1000-byte BEP 44 value cap, so PQ claim
//!   authentication would need a chunked multi-record claim.
//!   The claim is therefore only a discovery hint, exactly as
//!   documented: the authentication that counts is the hybrid
//!   (ML-DSA-65 + Ed25519) handshake signature and the safety
//!   number, and forging the endpoint signature quantumly still
//!   does not yield the identity keys needed to complete it.
//! - Publishing reveals the endpoint id, fingerprint and
//!   announcing IP:port to anyone who knows (or guesses) the
//!   exact username. That is what `Everyone` means; the other
//!   privacy modes never publish (see [`crate::username`]).
//! - Records expire: claims carry an expiry, the lifecycle
//!   republishes on the announce cadence, and leaving `Everyone`
//!   (or deleting/changing the username) publishes an expired
//!   tombstone so the slot stops resolving to us. DHT nodes may
//!   still serve a stale copy until it churns out.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use aether_p2p::{RecordLookup, RecordReceipt, RendezvousDht, RendezvousLookup};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::username::Username;

/// Claim wire version.
pub const USERNAME_CLAIM_VERSION: u8 = 1;
/// How long a published claim stays valid without republication.
pub const USERNAME_CLAIM_TTL_MILLIS: u64 = 24 * 60 * 60 * 1000;
/// Future-issued claims beyond this skew are rejected.
pub const USERNAME_CLAIM_MAX_SKEW_MILLIS: u64 = 5 * 60 * 1000;

/// How long a verified live claim is served from the
/// in-memory resolve cache instead of a fresh BEP 44 query.
/// Resolving a username is user-initiated (add contact), and
/// retries/re-adds of the same name are common; without a
/// cache every one paid a full iterative DHT query
/// (hundreds of ms warm, seconds cold) for a claim that
/// changes at most on the owner's announce cadence. Two
/// minutes bounds staleness after a rename/tombstone/
/// squat-overwrite to a window where the contact is still
/// unverified and the safety-number check is owed anyway;
/// expiry is re-checked on every cache hit, and
/// `NotFound` / `Invalid` / `TimedOut` are never cached —
/// a peer who just enabled Everyone must resolve on the
/// next try, not after a negative-cache penalty.
pub const USERNAME_CLAIM_CACHE_TTL_MILLIS: u64 = 2 * 60 * 1000;

/// Most usernames held in the resolve cache. User-initiated
/// resolves are few; the cap (with expiry pruning on
/// insert) only bounds a pathological caller.
const USERNAME_CLAIM_CACHE_MAX_ENTRIES: usize = 256;

/// One cached verified claim (see
/// [`USERNAME_CLAIM_CACHE_TTL_MILLIS`]).
#[derive(Clone, Debug)]
struct CachedClaim {
    claim: UsernameClaim,
    cached_at_millis: u64,
}

/// Process-wide username resolve cache, keyed by the exact
/// username string. Process-wide (not per-DHT-client)
/// because the app rebuilds its rendezvous client across
/// network changes and a per-client cache would cold-start
/// exactly when latency matters most. Claims are
/// self-consistent and verified before caching, so sharing
/// across clients/identities cannot inject a forged claim.
static CLAIM_CACHE: Mutex<Option<HashMap<String, CachedClaim>>> = Mutex::new(None);

/// Whether a claim cached at `cached_at_millis` may still
/// be served at `now_millis`: within the cache TTL (a
/// backwards clock jump is stale, never fresh) and still
/// live. Pure, for tests.
fn cached_claim_fresh(claim: &UsernameClaim, cached_at_millis: u64, now_millis: u64) -> bool {
    now_millis >= cached_at_millis
        && now_millis - cached_at_millis < USERNAME_CLAIM_CACHE_TTL_MILLIS
        && claim.is_live(now_millis)
}

fn cached_claim(username: &Username, now_millis: u64) -> Option<UsernameClaim> {
    let cache = CLAIM_CACHE.lock().ok()?;
    let entry = cache.as_ref()?.get(&username.to_string())?;
    cached_claim_fresh(&entry.claim, entry.cached_at_millis, now_millis)
        .then(|| entry.claim.clone())
}

/// Cache a verified live claim, or evict the name when
/// `claim` is a tombstone/expired (our own withdrawal must
/// stop resolving instantly, not after the TTL).
fn cache_claim(claim: &UsernameClaim, now_millis: u64) {
    let Ok(mut guard) = CLAIM_CACHE.lock() else {
        return;
    };
    let cache = guard.get_or_insert_with(HashMap::new);
    let key = claim.username.to_string();
    if !claim.is_live(now_millis) {
        cache.remove(&key);
        return;
    }
    cache.retain(|_, entry| cached_claim_fresh(&entry.claim, entry.cached_at_millis, now_millis));
    if cache.len() >= USERNAME_CLAIM_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
        if let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, entry)| entry.cached_at_millis)
            .map(|(name, _)| name.clone())
        {
            cache.remove(&oldest);
        }
    }
    // Never let an older claim overwrite a newer cached
    // one (a slow query racing a fresh publish).
    if cache
        .get(&key)
        .is_some_and(|entry| entry.claim.issued_at_millis > claim.issued_at_millis)
    {
        return;
    }
    cache.insert(
        key,
        CachedClaim {
            claim: claim.clone(),
            cached_at_millis: now_millis,
        },
    );
}

const CLAIM_MAGIC: &[u8; 6] = b"AEUN01";
const SLOT_CONTEXT: &str = "aether username slot v1";
const INFOHASH_CONTEXT: &str = "aether username announce v1";

/// Errors from username DHT operations.
#[derive(Debug, thiserror::Error)]
pub enum UsernameDhtError {
    /// Claim bytes/fields failed validation.
    #[error("invalid username claim: {0}")]
    Invalid(String),
    /// The DHT operation itself failed.
    #[error("username DHT failed: {0}")]
    Transport(String),
}

/// Result type for this module.
pub type Result<T> = std::result::Result<T, UsernameDhtError>;

fn invalid(message: impl Into<String>) -> UsernameDhtError {
    UsernameDhtError::Invalid(message.into())
}

impl From<aether_p2p::P2pError> for UsernameDhtError {
    fn from(error: aether_p2p::P2pError) -> Self {
        Self::Transport(error.to_string())
    }
}

/// BEP 5 infohash the owner announces under in `Everyone` mode;
/// anyone who knows the exact username derives the same value.
#[must_use]
pub fn username_infohash(username: &Username) -> [u8; 20] {
    let hash = blake3::derive_key(INFOHASH_CONTEXT, username.to_string().as_bytes());
    let mut infohash = [0u8; 20];
    infohash.copy_from_slice(&hash[..20]);
    infohash
}

/// Deterministic BEP 44 slot key for a username. Public by
/// construction — see the module docs on squatting.
fn slot_signing_key(username: &Username) -> SigningKey {
    let seed = blake3::derive_key(SLOT_CONTEXT, username.to_string().as_bytes());
    SigningKey::from_bytes(&seed)
}

/// A signed Everyone-mode username claim: who the username
/// currently points at. Self-consistent (endpoint-signed), never
/// proof of intended identity — safety-number check still owed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameClaim {
    /// The claimed username.
    pub username: Username,
    /// Identity fingerprint (64 hex chars) of the claimer.
    pub fingerprint: String,
    /// Endpoint id (Ed25519 public key) that signed the claim
    /// and that contacts dial.
    pub endpoint_id: [u8; 32],
    /// When the claim was issued (Unix millis).
    pub issued_at_millis: u64,
    /// When the claim stops being valid (Unix millis). A
    /// tombstone sets this at/before issuance.
    pub expires_at_millis: u64,
}

impl UsernameClaim {
    /// Build and sign a claim with the endpoint secret seed.
    /// `endpoint_id` is derived from the seed, so a claim can
    /// never name an endpoint it was not signed by.
    #[must_use]
    pub fn new(
        username: Username,
        fingerprint: String,
        endpoint_secret: &[u8; 32],
        now_millis: u64,
    ) -> Self {
        Self {
            username,
            fingerprint,
            endpoint_id: SigningKey::from_bytes(endpoint_secret)
                .verifying_key()
                .to_bytes(),
            issued_at_millis: now_millis,
            expires_at_millis: now_millis.saturating_add(USERNAME_CLAIM_TTL_MILLIS),
        }
    }

    /// An already-expired claim: publishing this withdraws the
    /// username (privacy change, rename, delete).
    #[must_use]
    pub fn tombstone(
        username: Username,
        fingerprint: String,
        endpoint_secret: &[u8; 32],
        now_millis: u64,
    ) -> Self {
        let mut claim = Self::new(username, fingerprint, endpoint_secret, now_millis);
        claim.expires_at_millis = now_millis;
        claim
    }

    /// Whether the claim is live at `now_millis`.
    #[must_use]
    pub fn is_live(&self, now_millis: u64) -> bool {
        self.expires_at_millis > now_millis
            && self.issued_at_millis <= now_millis.saturating_add(USERNAME_CLAIM_MAX_SKEW_MILLIS)
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let name = self.username.to_string();
        let mut out = Vec::with_capacity(6 + 1 + 1 + name.len() + 32 + 32 + 16);
        out.extend_from_slice(CLAIM_MAGIC);
        out.push(USERNAME_CLAIM_VERSION);
        #[expect(clippy::cast_possible_truncation)]
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&decode_fingerprint(&self.fingerprint).unwrap_or([0u8; 32]));
        out.extend_from_slice(&self.endpoint_id);
        out.extend_from_slice(&self.issued_at_millis.to_be_bytes());
        out.extend_from_slice(&self.expires_at_millis.to_be_bytes());
        out
    }

    /// Encode + endpoint-sign for the BEP 44 slot value
    /// (well under the 1000-byte cap).
    ///
    /// # Errors
    /// When the fingerprint is not 64 hex chars, or the secret
    /// does not match `endpoint_id`.
    pub fn encode_signed(&self, endpoint_secret: &[u8; 32]) -> Result<Vec<u8>> {
        decode_fingerprint(&self.fingerprint)?;
        let signing = SigningKey::from_bytes(endpoint_secret);
        if signing.verifying_key().to_bytes() != self.endpoint_id {
            return Err(invalid("endpoint secret does not match claim endpoint"));
        }
        let mut out = self.signing_bytes();
        let signature = signing.sign(&out).to_bytes();
        out.extend_from_slice(&signature);
        Ok(out)
    }

    /// Decode and verify a slot value for `expected` username:
    /// magic/version, username match, fingerprint shape, and the
    /// endpoint signature over the claim. Expiry is *not*
    /// rejected here — a tombstone is a valid decode; callers
    /// check [`Self::is_live`].
    ///
    /// # Errors
    /// On any malformed, mismatched or forged claim.
    pub fn decode_verified(bytes: &[u8], expected: &Username) -> Result<Self> {
        let fixed_tail = 32 + 32 + 8 + 8 + 64;
        if bytes.len() < 8 + fixed_tail || &bytes[..6] != CLAIM_MAGIC {
            return Err(invalid("bad magic or truncated claim"));
        }
        if bytes[6] != USERNAME_CLAIM_VERSION {
            return Err(invalid("unsupported claim version"));
        }
        let name_len = usize::from(bytes[7]);
        if bytes.len() != 8 + name_len + fixed_tail {
            return Err(invalid("claim length mismatch"));
        }
        let name = std::str::from_utf8(&bytes[8..8 + name_len])
            .map_err(|_| invalid("username is not UTF-8"))?;
        let username = Username::parse(name).map_err(|e| invalid(e.message()))?;
        if &username != expected {
            return Err(invalid("claim is for a different username"));
        }
        let mut offset = 8 + name_len;
        let fingerprint = hex_encode(&bytes[offset..offset + 32]);
        offset += 32;
        let mut endpoint_id = [0u8; 32];
        endpoint_id.copy_from_slice(&bytes[offset..offset + 32]);
        offset += 32;
        let issued_at_millis = u64::from_be_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| invalid("issued timestamp truncated"))?,
        );
        offset += 8;
        let expires_at_millis = u64::from_be_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| invalid("expiry timestamp truncated"))?,
        );
        offset += 8;
        let signature = Signature::from_slice(&bytes[offset..offset + 64])
            .map_err(|_| invalid("bad signature encoding"))?;
        let verifying =
            VerifyingKey::from_bytes(&endpoint_id).map_err(|_| invalid("bad endpoint key"))?;
        // Strict verification (as in aether-crypto sig.rs):
        // rejects small-order endpoint keys and non-canonical
        // signature scalars that plain `Verifier::verify`
        // would accept for a forged/squatted claim.
        verifying
            .verify_strict(&bytes[..offset], &signature)
            .map_err(|_| invalid("claim signature does not verify"))?;
        Ok(Self {
            username,
            fingerprint,
            endpoint_id,
            issued_at_millis,
            expires_at_millis,
        })
    }
}

fn decode_fingerprint(fingerprint_hex: &str) -> Result<[u8; 32]> {
    if fingerprint_hex.len() != 64 {
        return Err(invalid("fingerprint must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (i, pair) in fingerprint_hex.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| invalid("fingerprint is not hex"))?;
        out[i] = u8::from_str_radix(text, 16).map_err(|_| invalid("fingerprint is not hex"))?;
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Publish (or refresh) the Everyone-mode claim: BEP 44 slot
/// record (seq = issue millis, so a newer claim/tombstone wins)
/// plus a BEP 5 announce of the dialable endpoint port.
/// `stored_at == 0` on the receipt means it reached nobody and
/// must be retried, not reported as published.
///
/// # Errors
/// On claim encoding or DHT transport failure. The announce is
/// best-effort after a stored record: its failure is reported
/// only when the record also stored nowhere.
pub async fn publish_username_claim(
    dht: &RendezvousDht,
    claim: &UsernameClaim,
    endpoint_secret: &[u8; 32],
    port: u16,
) -> Result<RecordReceipt> {
    let value = claim.encode_signed(endpoint_secret)?;
    let slot = slot_signing_key(&claim.username).to_bytes();
    let seq = i64::try_from(claim.issued_at_millis).unwrap_or(i64::MAX);
    // Record PUT and announce are independent queries to
    // different DHT neighbourhoods; running them serially
    // taxed every publish/refresh the sum of both iterative
    // queries. Concurrently, publish latency is the slower
    // of the two. Announce only for live claims; a
    // tombstone must not keep advertising a dialable
    // endpoint for the name.
    let (receipt, announce) = if claim.is_live(claim.issued_at_millis) {
        let (receipt, announce) = tokio::join!(
            dht.publish_record(&slot, None, &value, seq),
            dht.announce(username_infohash(&claim.username), Some(port)),
        );
        (receipt?, Some(announce))
    } else {
        (dht.publish_record(&slot, None, &value, seq).await?, None)
    };
    if let Some(Err(e)) = announce
        && receipt.stored_at == 0
    {
        return Err(e.into());
    }
    // Seed/evict the resolve cache only when the record
    // actually landed: caching a claim stored nowhere
    // would make our own name resolve locally while nobody
    // else can find it — a lie the retry loop must see.
    if receipt.stored_at > 0 {
        cache_claim(claim, claim.issued_at_millis);
    }
    Ok(receipt)
}

/// Outcome of resolving a bare username.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsernameLookup {
    /// A live, verified claim. Still unverified as to *intent*:
    /// keep the contact unverified, safety-number check owed.
    Found(Box<UsernameClaim>),
    /// The slot answered with a tombstone/expired claim, or no
    /// record: the username does not currently resolve.
    NotFound,
    /// The slot answered with bytes that fail verification
    /// (forged/corrupt/squatter garbage) — distinct from absent.
    Invalid,
    /// No answer in time; says nothing about existence.
    TimedOut,
}

/// Resolve a bare username through its DHT slot. A fresh
/// verified claim in the resolve cache (see
/// [`USERNAME_CLAIM_CACHE_TTL_MILLIS`]) answers instantly
/// with no DHT query; anything else asks the DHT and
/// caches only a live verified `Found`.
pub async fn lookup_username(
    dht: &RendezvousDht,
    username: &Username,
    now_millis: u64,
    timeout: Duration,
) -> UsernameLookup {
    if let Some(claim) = cached_claim(username, now_millis) {
        return UsernameLookup::Found(Box::new(claim));
    }
    let slot_public = slot_signing_key(username).verifying_key().to_bytes();
    match dht.lookup_record(&slot_public, None, timeout).await {
        RecordLookup::Found(record) => {
            match UsernameClaim::decode_verified(&record.value, username) {
                Ok(claim) if claim.is_live(now_millis) => {
                    cache_claim(&claim, now_millis);
                    UsernameLookup::Found(Box::new(claim))
                }
                Ok(claim) => {
                    // Tombstone/expired: evict any cached
                    // copy so the name stops resolving now.
                    cache_claim(&claim, now_millis);
                    UsernameLookup::NotFound
                }
                Err(_) => UsernameLookup::Invalid,
            }
        }
        RecordLookup::NotFound => UsernameLookup::NotFound,
        RecordLookup::TimedOut => UsernameLookup::TimedOut,
    }
}

/// Dialable candidates announcing under the username (owner
/// online now). Unauthenticated; the claim + handshake decide.
pub async fn lookup_username_candidates(
    dht: &RendezvousDht,
    username: &Username,
    timeout: Duration,
) -> RendezvousLookup {
    dht.lookup_peers(username_infohash(username), timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(now: u64) -> (UsernameClaim, [u8; 32]) {
        let secret = [7u8; 32];
        (
            UsernameClaim::new(
                Username::parse("imran.42").unwrap(),
                "ab".repeat(32),
                &secret,
                now,
            ),
            secret,
        )
    }

    #[test]
    fn claim_round_trips_and_verifies() {
        let (claim, secret) = claim(1_800_000_000_000);
        let bytes = claim.encode_signed(&secret).unwrap();
        assert!(bytes.len() <= 1000, "BEP44 value cap");
        let decoded =
            UsernameClaim::decode_verified(&bytes, &Username::parse("imran.42").unwrap()).unwrap();
        assert_eq!(decoded, claim);
        assert!(decoded.is_live(1_800_000_000_000));
    }

    #[test]
    fn forged_or_mismatched_claim_rejected() {
        let (claim, secret) = claim(1_800_000_000_000);
        let bytes = claim.encode_signed(&secret).unwrap();
        // Different username slot.
        assert!(
            UsernameClaim::decode_verified(&bytes, &Username::parse("imran.43").unwrap()).is_err()
        );
        // Tampered fingerprint byte breaks the signature.
        let mut tampered = bytes.clone();
        tampered[20] ^= 1;
        assert!(
            UsernameClaim::decode_verified(&tampered, &Username::parse("imran.42").unwrap())
                .is_err()
        );
        // Wrong secret cannot sign for this endpoint.
        assert!(claim.encode_signed(&[9u8; 32]).is_err());
        // Bad fingerprint shape refused at encode.
        let mut bad = claim.clone();
        bad.fingerprint = "xyz".to_string();
        assert!(bad.encode_signed(&secret).is_err());
    }

    #[test]
    fn tombstone_decodes_but_is_not_live() {
        let secret = [7u8; 32];
        let now = 1_800_000_000_000;
        let tombstone = UsernameClaim::tombstone(
            Username::parse("imran.42").unwrap(),
            "ab".repeat(32),
            &secret,
            now,
        );
        let bytes = tombstone.encode_signed(&secret).unwrap();
        let decoded =
            UsernameClaim::decode_verified(&bytes, &Username::parse("imran.42").unwrap()).unwrap();
        assert!(!decoded.is_live(now));
        assert!(!decoded.is_live(now + 60_000));
    }

    #[test]
    fn claim_cache_freshness_and_tombstone_eviction() {
        let secret = [7u8; 32];
        let now = 1_800_000_000_000;
        let name = Username::parse("cachetest.99").unwrap();
        let live = UsernameClaim::new(name.clone(), "ab".repeat(32), &secret, now);
        // Fresh within the TTL, stale at/after it, stale on
        // a backwards clock, and never fresh once expired.
        assert!(cached_claim_fresh(&live, now, now));
        assert!(cached_claim_fresh(
            &live,
            now,
            now + USERNAME_CLAIM_CACHE_TTL_MILLIS - 1
        ));
        assert!(!cached_claim_fresh(
            &live,
            now,
            now + USERNAME_CLAIM_CACHE_TTL_MILLIS
        ));
        assert!(!cached_claim_fresh(&live, now, now - 1));
        assert!(!cached_claim_fresh(
            &live,
            now,
            now + USERNAME_CLAIM_TTL_MILLIS
        ));
        // Round-trip through the real cache, then a
        // tombstone evicts instantly instead of at TTL.
        cache_claim(&live, now);
        assert_eq!(cached_claim(&name, now), Some(live));
        let tombstone =
            UsernameClaim::tombstone(name.clone(), "ab".repeat(32), &secret, now + 1000);
        cache_claim(&tombstone, now + 1000);
        assert_eq!(cached_claim(&name, now + 1000), None);
    }

    #[test]
    fn slot_and_infohash_are_username_bound() {
        let a = Username::parse("imran.42").unwrap();
        let b = Username::parse("imran.43").unwrap();
        assert_eq!(username_infohash(&a), username_infohash(&a));
        assert_ne!(username_infohash(&a), username_infohash(&b));
        assert_ne!(
            slot_signing_key(&a).verifying_key(),
            slot_signing_key(&b).verifying_key()
        );
    }
}
