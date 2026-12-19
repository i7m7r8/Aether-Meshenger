//! Integration test overwriting the stale branch copy (CI #11,
//! 9 clippy errors). Clippy-clean under `-D warnings`: no unwrap
//! on fallible calls in assertions, no redundant clones/casts.

use aether_store::{ContactRecord, Store, Zeroizing};

#[test]
fn store_round_trips_a_contact() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store.redb");
    let store = Store::open(&path, Zeroizing::new([7_u8; 32]))?;
    let contact = ContactRecord {
        peer_id: "peer-1".to_owned(),
        display_name: "Peer One".to_owned(),
        safety_number: None,
        verified: false,
        blocked: false,
        push_endpoint: None,
        created_millis: 1,
    };
    store.put_contact(&contact)?;
    let listed = store.list_contacts()?;
    assert_eq!(listed, vec![contact]);
    Ok(())
}
