//! A stored record is never lost or replaced because a read failed: the service refuses to resume when the partner registry,
//! a token or any page of a partner's records cannot be read (or a stored record does not read), and a save never replaces
//! a different record already stored at its index (the same record again, a retried save, is taken). Loopback stand-in only.

use super::state::ProtoState;
use crate::fake_firestore::{records_doc, FakeFirestore};
use crate::transparency_persistence::save_record;
use entropa_core::pqc::Probe;

const E: &str = "e";

/// Partner `acme` with records r0..r{n-1}, stored with times 100, 101, ...
fn seeded(f: &FakeFirestore, n: usize) {
    f.put_partner("acme");
    for i in 0..n {
        f.put_record(E, "acme", i, format!("r{i}").as_bytes(), 100 + i as u64);
    }
}

fn stored(f: &FakeFirestore, i: usize) -> Option<(Vec<u8>, u64)> {
    f.record(E, "acme", i)
}

fn r(i: usize) -> Option<(Vec<u8>, u64)> {
    Some((format!("r{i}").into_bytes(), 100 + i as u64))
}

#[tokio::test]
async fn tp1_a_partner_registry_that_cannot_be_read_refuses_to_resume() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    f.db.lock().unwrap().fail_partner_list = true;
    assert!(
        ProtoState::resume(E, Probe::spawn()).await.is_err(),
        "resumed with no partners after the registry read failed"
    );
}

#[tokio::test]
async fn tp2_a_page_of_records_that_cannot_be_read_refuses_to_resume() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    f.db.lock().unwrap().fail_records_page = Some(1);
    assert!(
        ProtoState::resume(E, Probe::spawn()).await.is_err(),
        "resumed with only the first page of records"
    );
}

#[tokio::test]
async fn tp3_no_token_refuses_to_resume() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    f.token(false);
    assert!(
        ProtoState::resume(E, Probe::spawn()).await.is_err(),
        "resumed without being able to read anything"
    );
}

#[tokio::test]
async fn tp4_a_stored_record_that_does_not_read_refuses_to_resume() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    f.db.lock().unwrap().docs.insert(
        records_doc(E, "acme", 3),
        serde_json::json!({
            "index": {"integerValue": "3"},
            "record_hex": {"stringValue": "not hex"},
            "submitted_at": {"integerValue": "103"},
        }),
    );
    assert!(
        ProtoState::resume(E, Probe::spawn()).await.is_err(),
        "resumed without the record that did not read"
    );
}

#[tokio::test]
async fn tp5_a_save_never_replaces_a_different_stored_record() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    assert!(
        !save_record(E, "acme", 2, b"other", 999).await,
        "a save over a stored record reported success"
    );
    assert_eq!(stored(&f, 2), r(2), "the stored record was replaced");
}

#[tokio::test]
async fn tp6_a_retried_save_of_the_same_record_is_taken() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    assert!(save_record(E, "acme", 2, b"r2", 102).await);
    assert_eq!(stored(&f, 2), r(2));
}

#[tokio::test]
async fn tp7_after_a_full_resume_the_next_record_goes_after_the_stored_ones() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    let s = ProtoState::resume(E, Probe::spawn()).await.unwrap();
    assert_eq!(s.ingest("acme", b"r3").await, Ok(3));
    for i in 0..3 {
        assert_eq!(stored(&f, i), r(i), "record {i} changed");
    }
    assert_eq!(stored(&f, 3).map(|(b, _)| b), Some(b"r3".to_vec()));
}

#[tokio::test]
async fn tp8_a_read_that_failed_at_start_never_leads_to_an_overwrite() {
    let f = FakeFirestore::start().await;
    seeded(&f, 3);
    f.db.lock().unwrap().fail_records_page = Some(1);
    if let Ok(s) = ProtoState::resume(E, Probe::spawn()).await {
        f.db.lock().unwrap().fail_records_page = None;
        let _ = s.ingest("acme", b"new").await;
    }
    for i in 0..3 {
        assert_eq!(stored(&f, i), r(i), "stored record {i} was overwritten");
    }
}

#[tokio::test]
async fn tp9_partners_past_the_first_page_of_the_registry_are_resumed() {
    let f = FakeFirestore::start().await;
    for (n, slug) in ["acme", "bolt", "cork", "dove", "echo"].iter().enumerate() {
        f.put_partner(slug);
        f.put_record(E, slug, 0, b"r0", 100 + n as u64);
    }
    let s = ProtoState::resume(E, Probe::spawn()).await.unwrap();
    for slug in ["acme", "bolt", "cork", "dove", "echo"] {
        assert_eq!(s.len(slug), 1, "{slug} was not resumed");
    }
}
