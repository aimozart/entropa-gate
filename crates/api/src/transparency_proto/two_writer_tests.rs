//! Two instances writing one partner's tree, each with its own copy in memory: a record is created once at its index before
//! it joins a tree, an instance that finds its next index taken reloads the partner's tree from storage and takes the next
//! free index (at most three tries), and one that keeps losing answers 503 and signs nothing. So both records survive, and
//! no two checkpoints signed under the one key name different roots at one size. Loopback stand-in only.

use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use entropa_core::pqc::Probe;
use entropa_core::transparency_log::Checkpoint;
use tower::ServiceExt;

const E: &str = "e";

/// The one service key both instances load (a test seed).
fn key() -> Probe {
    Probe::from_signing_key_hex(&"11".repeat(32)).unwrap()
}

fn seeded(f: &FakeFirestore) {
    f.db.lock().unwrap().docs.insert(
        "partners/acme".to_string(),
        serde_json::json!({
            "email": {"stringValue": "acme@example.test"},
            "api_key_hash": {"stringValue": crate::admin::crypto::hash_key("k-acme")},
        }),
    );
    for i in 0..2 {
        f.put_record(E, "acme", i, format!("r{i}").as_bytes(), 100 + i as u64);
    }
}

fn checkpoint(s: &ProtoState) -> Option<Checkpoint> {
    s.partners
        .lock()
        .unwrap()
        .get("acme")
        .and_then(|p| p.latest_checkpoint.clone())
}

#[tokio::test]
async fn tp2a_two_instances_appending_from_one_length_keep_both_records_and_one_root_per_size() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let a = ProtoState::resume(E, key()).await.unwrap();
    let b = ProtoState::resume(E, key()).await.unwrap();
    let mut signed: Vec<Checkpoint> = [checkpoint(&a), checkpoint(&b)]
        .into_iter()
        .flatten()
        .collect();
    let ra = a.ingest("acme", b"from-a").await;
    signed.extend(checkpoint(&a));
    let rb = b.ingest("acme", b"from-b").await;
    signed.extend(checkpoint(&b));
    assert_eq!(ra, Ok(2));
    assert_eq!(
        f.record(E, "acme", 2).map(|r| r.0),
        Some(b"from-a".to_vec()),
        "the first record was lost"
    );
    assert_eq!(
        rb,
        Ok(3),
        "the second instance did not move past the record the first one stored"
    );
    assert_eq!(
        f.record(E, "acme", 3).map(|r| r.0),
        Some(b"from-b".to_vec()),
        "the second record was lost"
    );
    for x in &signed {
        for y in &signed {
            assert!(
                x.size != y.size || x.root == y.root,
                "two roots signed under one key at size {}",
                x.size
            );
        }
    }
}

#[tokio::test]
async fn tp2b_an_instance_that_keeps_losing_the_race_signs_nothing_and_stores_nothing_over_others()
{
    let f = FakeFirestore::start().await;
    seeded(&f);
    let b = ProtoState::resume(E, key()).await.unwrap();
    let before = checkpoint(&b);
    f.db.lock().unwrap().steal_record_writes = true;
    assert!(b.ingest("acme", b"from-b").await.is_err());
    assert_eq!(
        checkpoint(&b),
        before,
        "a checkpoint was signed after losing every try"
    );
    for i in 2..6 {
        if let Some((bytes, _)) = f.record(E, "acme", i) {
            assert_eq!(
                bytes,
                b"another writer".to_vec(),
                "record {i} was overwritten"
            );
        }
    }
}

#[tokio::test]
async fn tp2c_a_submission_that_keeps_losing_the_race_is_answered_503() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let b = ProtoState::resume(E, key()).await.unwrap();
    f.db.lock().unwrap().steal_record_writes = true;
    let resp = super::router(b)
        .oneshot(
            axum::http::Request::post("/api/tx")
                .header("authorization", "Bearer k-acme")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(r#"{"payload":"x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
}
