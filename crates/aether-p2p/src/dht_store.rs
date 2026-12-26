//! BEP 44 record-store seam: the trait every app/core DHT
//! publish/poll path drives, the production
//! [`RendezvousDht`] implementation, and an in-memory fake
//! with faithful BEP 44 slot semantics for simulation.
//!
//! Why this exists: app DHT publish/poll had zero tests —
//! every caller named the concrete mainline client, so the
//! only way to exercise identity-record publish, deposit
//! create/poll/ingest or mailbox deposit/fetch was two
//! physical phones on the public DHT. The contact
//! simulation gate (`aether-app` test harness) drives the
//! real app-layer rounds against [`FakeDhtStore`] with
//! dialling disabled; production rounds drive the same code
//! against [`RendezvousDht`].
//!
//! The trait is object-safe (boxed futures) so one
//! `Arc<dyn DhtRecordStore>` can be shared by every phase of
//! a round and cloned into detached ack/fetch tasks exactly
//! like the concrete client was.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;

use crate::rendezvous::{
    DhtRecord, ImmutableLookup, MAX_RECORD_SALT_BYTES, MAX_RECORD_VALUE_BYTES, RecordLookup,
    RecordReceipt, RendezvousDht, immutable_target,
};

/// Boxed future returned by every [`DhtRecordStore`] method.
pub type DhtStoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Shared record store: one per app instance in production
/// (wrapping its [`RendezvousDht`]), one shared fake in
/// simulation.
pub type SharedDhtStore = Arc<dyn DhtRecordStore>;

/// The BEP 44 mutable/immutable record surface the
/// first-contact, mailbox, membership and related DHT
/// modules actually use. Semantics are exactly
/// [`RendezvousDht`]'s documented ones: `stored_at == 0`
/// means stored nowhere and must be retried, `NotFound`
/// means the DHT answered and no record exists, `TimedOut`
/// means nobody answered (never conflated with absence).
pub trait DhtRecordStore: Send + Sync {
    /// Publish a mutable record; see
    /// [`RendezvousDht::publish_record`].
    fn publish_record<'a>(
        &'a self,
        signing_key_bytes: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        value: &'a [u8],
        seq: i64,
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>> {
        self.publish_record_cas(signing_key_bytes, salt, value, seq, None)
    }

    /// Publish with BEP 44 compare-and-swap; see
    /// [`RendezvousDht::publish_record_cas`].
    fn publish_record_cas<'a>(
        &'a self,
        signing_key_bytes: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        value: &'a [u8],
        seq: i64,
        cas: Option<i64>,
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>>;

    /// Read the most recent verified record for
    /// `public_key` + `salt`; see
    /// [`RendezvousDht::lookup_record`].
    fn lookup_record<'a>(
        &'a self,
        public_key: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        timeout: Duration,
    ) -> DhtStoreFuture<'a, RecordLookup>;

    /// Publish a BEP 44 immutable item; see
    /// [`RendezvousDht::publish_immutable`].
    fn publish_immutable<'a>(
        &'a self,
        value: &'a [u8],
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>>;

    /// Read a BEP 44 immutable item by target; see
    /// [`RendezvousDht::lookup_immutable`].
    fn lookup_immutable(
        &self,
        target: [u8; 20],
        timeout: Duration,
    ) -> DhtStoreFuture<'_, ImmutableLookup>;
}

impl DhtRecordStore for RendezvousDht {
    fn publish_record_cas<'a>(
        &'a self,
        signing_key_bytes: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        value: &'a [u8],
        seq: i64,
        cas: Option<i64>,
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>> {
        Box::pin(RendezvousDht::publish_record_cas(
            self,
            signing_key_bytes,
            salt,
            value,
            seq,
            cas,
        ))
    }

    fn lookup_record<'a>(
        &'a self,
        public_key: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        timeout: Duration,
    ) -> DhtStoreFuture<'a, RecordLookup> {
        Box::pin(RendezvousDht::lookup_record(
            self, public_key, salt, timeout,
        ))
    }

    fn publish_immutable<'a>(
        &'a self,
        value: &'a [u8],
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>> {
        Box::pin(RendezvousDht::publish_immutable(self, value))
    }

    fn lookup_immutable(
        &self,
        target: [u8; 20],
        timeout: Duration,
    ) -> DhtStoreFuture<'_, ImmutableLookup> {
        Box::pin(RendezvousDht::lookup_immutable(self, target, timeout))
    }
}

/// Counters a simulation asserts on: proof bytes actually
/// moved through the store (and how many puts stored
/// nowhere under fault injection).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FakeDhtStats {
    /// Mutable puts attempted.
    pub puts: u64,
    /// Mutable puts that stored (receipt `stored_at > 0`).
    pub stored_puts: u64,
    /// Mutable puts dropped by fault injection
    /// (receipt `stored_at == 0`, nothing stored).
    pub dropped_puts: u64,
    /// Mutable lookups attempted.
    pub gets: u64,
    /// Immutable puts attempted.
    pub immutable_puts: u64,
    /// Immutable lookups attempted.
    pub immutable_gets: u64,
}

/// `stored_at` a successful fake put reports. The exact
/// number models a healthy neighbourhood (callers test
/// healthy thresholds and log
/// the weakest chunk); a small neighbourhood-sized value
/// keeps logs honest about being a simulation.
const FAKE_STORED_AT: u32 = 8;

#[derive(Default)]
struct FakeInner {
    records: HashMap<([u8; 32], Vec<u8>), DhtRecord>,
    immutable: HashMap<[u8; 20], Vec<u8>>,
    stats: FakeDhtStats,
    drop_puts: bool,
    fail_puts: bool,
    offline: bool,
}

/// In-memory BEP 44 store with the slot semantics callers
/// depend on:
///
/// - one record per (public key, salt); a put only replaces
///   it with a strictly greater `seq` (equal `seq` + equal
///   value is an idempotent re-store; equal/lower `seq`
///   with a different value stores nowhere, exactly like
///   storing nodes keeping the version they hold);
/// - CAS mismatch is a transport error naming the conflict,
///   never a silent clobber;
/// - empty/oversized values and oversized salts are frame
///   errors; a lookup with an oversized salt is `NotFound`;
/// - fault injection: `drop_puts` (stored nowhere),
///   `fail_puts` (transport error), `offline` (puts error,
///   lookups `TimedOut`/`Unresolved` — nobody answered,
///   never a claimed absence).
///
/// Deliberate differences from the public DHT, stated so
/// simulation results are not over-claimed: no propagation
/// delay, no churn/expiry, no Sybil neighbourhood (one
/// authoritative copy per slot), and no seq clock-plausibility
/// check (that check is client-side in
/// [`RendezvousDht::publish_record_cas`] against the wall
/// clock; the fake has no clock). Signature verification is
/// not modelled either: the fake derives the slot key from
/// the signing key exactly as BEP 44 addressing does, so a
/// caller cannot write another key's slot through this API,
/// and [`Self::insert_raw`] exists for squatter/poison
/// scenarios that need a record the API would never write.
#[derive(Default)]
pub struct FakeDhtStore {
    inner: Mutex<FakeInner>,
}

impl FakeDhtStore {
    /// Empty store, no faults injected.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of the movement counters.
    #[must_use]
    pub fn stats(&self) -> FakeDhtStats {
        self.inner.lock().map_or_default(|inner| inner.stats)
    }

    /// Records currently held (mutable slots).
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.inner.lock().map_or(0, |inner| inner.records.len())
    }

    /// Every put stores nowhere (receipt `stored_at == 0`)
    /// while set: the CGNAT/isolated-neighbourhood failure.
    pub fn set_drop_puts(&self, drop: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.drop_puts = drop;
        }
    }

    /// Every put fails with a transport error while set.
    pub fn set_fail_puts(&self, fail: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.fail_puts = fail;
        }
    }

    /// Nobody answers while set: puts error, lookups time
    /// out (never `NotFound`).
    pub fn set_offline(&self, offline: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.offline = offline;
        }
    }

    /// Plant a record directly in a slot, bypassing seq/CAS
    /// rules: slot squatting / poisoned-neighbourhood
    /// scenarios. The record still has to pass the caller's
    /// own content verification, exactly as on the real DHT.
    pub fn insert_raw(&self, public_key: [u8; 32], salt: Option<&[u8]>, seq: i64, value: Vec<u8>) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.records.insert(
                (public_key, salt.unwrap_or_default().to_vec()),
                DhtRecord { value, seq },
            );
        }
    }
}

fn validate_put(salt: Option<&[u8]>, value: &[u8], seq: i64) -> crate::Result<()> {
    if value.is_empty() || value.len() > MAX_RECORD_VALUE_BYTES {
        return Err(crate::P2pError::Frame(format!(
            "DHT record value is {} bytes, must be 1..={MAX_RECORD_VALUE_BYTES} (BEP 44)",
            value.len()
        )));
    }
    if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
        return Err(crate::P2pError::Frame(format!(
            "DHT record salt exceeds {MAX_RECORD_SALT_BYTES} bytes"
        )));
    }
    if seq < 0 {
        return Err(crate::P2pError::Frame(format!(
            "DHT record seq {seq} is not a plausible Unix-millis timestamp"
        )));
    }
    Ok(())
}

impl DhtRecordStore for FakeDhtStore {
    fn publish_record_cas<'a>(
        &'a self,
        signing_key_bytes: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        value: &'a [u8],
        seq: i64,
        cas: Option<i64>,
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>> {
        Box::pin(async move {
            validate_put(salt, value, seq)?;
            if let Some(cas) = cas
                && (cas >= seq || cas < 0)
            {
                return Err(crate::P2pError::Frame(format!(
                    "DHT record cas {cas} must be a plausible seq below {seq}"
                )));
            }
            let public_key = SigningKey::from_bytes(signing_key_bytes)
                .verifying_key()
                .to_bytes();
            let key = (public_key, salt.unwrap_or_default().to_vec());
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| crate::P2pError::Transport("fake DHT store poisoned".into()))?;
            inner.stats.puts += 1;
            if inner.offline {
                return Err(crate::P2pError::Transport(
                    "DHT record publish timed out".into(),
                ));
            }
            if inner.fail_puts {
                return Err(crate::P2pError::Transport(
                    "DHT record publish failed: injected failure".into(),
                ));
            }
            if inner.drop_puts {
                inner.stats.dropped_puts += 1;
                return Ok(RecordReceipt {
                    target: [0u8; 20],
                    stored_at: 0,
                });
            }
            if let Some(cas) = cas {
                let current = inner.records.get(&key).map(|record| record.seq);
                if current != Some(cas) {
                    return Err(crate::P2pError::Transport(format!(
                        "DHT record CAS conflict (re-probe before retry): \
                         slot seq {current:?}, cas {cas}"
                    )));
                }
            }
            let stored = match inner.records.get(&key) {
                None => true,
                // Newer version, or idempotent re-put of the
                // identical version.
                Some(existing) => {
                    seq > existing.seq || (seq == existing.seq && existing.value == value)
                }
            };
            if stored {
                inner.records.insert(
                    key,
                    DhtRecord {
                        value: value.to_vec(),
                        seq,
                    },
                );
                inner.stats.stored_puts += 1;
                Ok(RecordReceipt {
                    target: [0u8; 20],
                    stored_at: FAKE_STORED_AT,
                })
            } else {
                // Storing nodes keep the version they hold:
                // the put reached them and stored nowhere new.
                Ok(RecordReceipt {
                    target: [0u8; 20],
                    stored_at: 0,
                })
            }
        })
    }

    fn lookup_record<'a>(
        &'a self,
        public_key: &'a [u8; 32],
        salt: Option<&'a [u8]>,
        _timeout: Duration,
    ) -> DhtStoreFuture<'a, RecordLookup> {
        Box::pin(async move {
            if salt.is_some_and(|salt| salt.len() > MAX_RECORD_SALT_BYTES) {
                return RecordLookup::NotFound;
            }
            let Ok(mut inner) = self.inner.lock() else {
                return RecordLookup::TimedOut;
            };
            inner.stats.gets += 1;
            if inner.offline {
                return RecordLookup::TimedOut;
            }
            match inner
                .records
                .get(&(*public_key, salt.unwrap_or_default().to_vec()))
            {
                Some(record) => RecordLookup::Found(record.clone()),
                None => RecordLookup::NotFound,
            }
        })
    }

    fn publish_immutable<'a>(
        &'a self,
        value: &'a [u8],
    ) -> DhtStoreFuture<'a, crate::Result<RecordReceipt>> {
        Box::pin(async move {
            if value.is_empty() || value.len() > MAX_RECORD_VALUE_BYTES {
                return Err(crate::P2pError::Frame(format!(
                    "DHT immutable value is {} bytes, must be 1..={MAX_RECORD_VALUE_BYTES} (BEP 44)",
                    value.len()
                )));
            }
            let target = immutable_target(value);
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| crate::P2pError::Transport("fake DHT store poisoned".into()))?;
            inner.stats.immutable_puts += 1;
            if inner.offline || inner.fail_puts {
                return Err(crate::P2pError::Transport(
                    "DHT immutable publish failed: injected failure".into(),
                ));
            }
            if inner.drop_puts {
                inner.stats.dropped_puts += 1;
                return Ok(RecordReceipt {
                    target,
                    stored_at: 0,
                });
            }
            inner.immutable.insert(target, value.to_vec());
            // Mirror the real client: immutable receipts
            // carry stored_at 0 (unknown), never a fake count.
            Ok(RecordReceipt {
                target,
                stored_at: 0,
            })
        })
    }

    fn lookup_immutable(
        &self,
        target: [u8; 20],
        _timeout: Duration,
    ) -> DhtStoreFuture<'_, ImmutableLookup> {
        Box::pin(async move {
            let Ok(mut inner) = self.inner.lock() else {
                return ImmutableLookup::Unresolved;
            };
            inner.stats.immutable_gets += 1;
            if inner.offline {
                return ImmutableLookup::Unresolved;
            }
            match inner.immutable.get(&target) {
                Some(value) if immutable_target(value) == target => {
                    ImmutableLookup::Found(value.clone())
                }
                _ => ImmutableLookup::Unresolved,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn fake_store_seq_cas_and_salt_semantics() {
        block_on(async {
            let store = FakeDhtStore::new();
            let secret = [7u8; 32];
            let public = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
            let receipt = store
                .publish_record(&secret, None, b"v1", 1_000)
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
            // Lower seq with a different value stores nowhere
            // and does not clobber.
            let receipt = store
                .publish_record(&secret, None, b"stale", 999)
                .await
                .unwrap();
            assert_eq!(receipt.stored_at, 0);
            // Equal seq + identical value is idempotent.
            let receipt = store
                .publish_record(&secret, None, b"v1", 1_000)
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
            // Equal seq + different value stores nowhere.
            let receipt = store
                .publish_record(&secret, None, b"fork", 1_000)
                .await
                .unwrap();
            assert_eq!(receipt.stored_at, 0);
            match store
                .lookup_record(&public, None, Duration::from_secs(1))
                .await
            {
                RecordLookup::Found(record) => {
                    assert_eq!(record.value, b"v1");
                    assert_eq!(record.seq, 1_000);
                }
                other => panic!("expected Found, got {other:?}"),
            }
            // Salted slot is a different slot.
            assert_eq!(
                store
                    .lookup_record(&public, Some(b"salt"), Duration::from_secs(1))
                    .await,
                RecordLookup::NotFound
            );
            // CAS: wrong current seq conflicts, right one stores.
            assert!(
                store
                    .publish_record_cas(&secret, None, b"v2", 2_000, Some(500))
                    .await
                    .is_err()
            );
            let receipt = store
                .publish_record_cas(&secret, None, b"v2", 2_000, Some(1_000))
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
            // Validation mirrors the real client.
            assert!(
                store
                    .publish_record(&secret, None, b"", 3_000)
                    .await
                    .is_err()
            );
            assert!(
                store
                    .publish_record(&secret, Some(&[0u8; 65]), b"x", 3_000)
                    .await
                    .is_err()
            );
            assert_eq!(
                store
                    .lookup_record(&public, Some(&[0u8; 65]), Duration::from_secs(1))
                    .await,
                RecordLookup::NotFound
            );
        });
    }

    #[test]
    fn fake_store_fault_injection_drop_fail_offline() {
        block_on(async {
            let store = FakeDhtStore::new();
            let secret = [9u8; 32];
            let public = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
            store.set_drop_puts(true);
            let receipt = store
                .publish_record(&secret, None, b"lost", 1_000)
                .await
                .unwrap();
            assert_eq!(receipt.stored_at, 0);
            assert_eq!(store.stats().dropped_puts, 1);
            assert_eq!(
                store
                    .lookup_record(&public, None, Duration::from_secs(1))
                    .await,
                RecordLookup::NotFound,
                "dropped put must not exist"
            );
            store.set_drop_puts(false);
            store.set_fail_puts(true);
            assert!(
                store
                    .publish_record(&secret, None, b"lost", 1_000)
                    .await
                    .is_err()
            );
            store.set_fail_puts(false);
            store.set_offline(true);
            assert!(
                store
                    .publish_record(&secret, None, b"lost", 1_000)
                    .await
                    .is_err()
            );
            assert_eq!(
                store
                    .lookup_record(&public, None, Duration::from_secs(1))
                    .await,
                RecordLookup::TimedOut,
                "offline is unknown, never a claimed absence"
            );
            store.set_offline(false);
            let receipt = store
                .publish_record(&secret, None, b"landed", 1_000)
                .await
                .unwrap();
            assert!(receipt.stored_at > 0);
        });
    }

    #[test]
    fn fake_store_immutable_round_trip() {
        block_on(async {
            let store = FakeDhtStore::new();
            let receipt = store.publish_immutable(b"chunk").await.unwrap();
            assert_eq!(receipt.target, immutable_target(b"chunk"));
            assert_eq!(receipt.stored_at, 0, "immutable stored_at is unknown");
            assert_eq!(
                store
                    .lookup_immutable(receipt.target, Duration::from_secs(1))
                    .await,
                ImmutableLookup::Found(b"chunk".to_vec())
            );
            assert_eq!(
                store
                    .lookup_immutable([0u8; 20], Duration::from_secs(1))
                    .await,
                ImmutableLookup::Unresolved
            );
        });
    }
}
