//! A submission is recorded once however often it arrives: a queued message by its Pub/Sub message id, a direct post by its
//! Idempotency-Key header. A repeat (a redelivery after a lost ack, after a restart, or to a second instance) is
//! acknowledged without appending. And after a partner's save fails, that partner's later messages in the same batch are
//! left for redelivery unprocessed, so their order is kept. Loopback stand-in only.

use super::push::handle_push;
use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use crate::pull_subscriber::FakeSubscriber;
use crate::sequencer::drain_and_process;
use base64::Engine;
use entropa_core::pqc::Probe;
use tower::ServiceExt;

const E: &str = "e";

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
}

fn inner(payload: &str) -> Vec<u8> {
    serde_json::json!({"partner": "acme", "payload": payload})
        .to_string()
        .into_bytes()
}

fn pushed(message_id: &str, payload: &str) -> Vec<u8> {
    serde_json::json!({
        "message": {
            "data": base64::engine::general_purpose::STANDARD.encode(inner(payload)),
            "messageId": message_id,
        }
    })
    .to_string()
    .into_bytes()
}

async fn post_tx(s: &ProtoState, idempotency_key: Option<&str>) -> (u16, serde_json::Value) {
    let mut req = axum::http::Request::post("/api/tx")
        .header("authorization", "Bearer k-acme")
        .header("content-type", "application/json");
    if let Some(k) = idempotency_key {
        req = req.header("idempotency-key", k);
    }
    let resp = super::router(s.clone())
        .oneshot(
            req.body(axum::body::Body::from(r#"{"payload":"x"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

#[tokio::test]
async fn d1_the_same_pushed_message_twice_is_one_record() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        handle_push(&s, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        handle_push(&s, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        f.record_count(E, "acme"),
        1,
        "a redelivery was stored again"
    );
    assert_eq!(s.len("acme"), 1, "a redelivery joined the tree again");
}

#[tokio::test]
async fn d2_a_failed_ack_then_the_redelivery_is_one_record() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    let sub = FakeSubscriber::default();
    sub.push_with_id("ack-1", "m-1", &inner("a"));
    sub.fail_acks.store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(drain_and_process(&s, &sub, 10).await.is_err());
    sub.push_with_id("ack-2", "m-1", &inner("a"));
    drain_and_process(&s, &sub, 10).await.unwrap();
    assert_eq!(
        f.record_count(E, "acme"),
        1,
        "the redelivery was stored again"
    );
    assert_eq!(*sub.acked.lock().unwrap(), ["ack-2".to_string()]);
}

#[tokio::test]
async fn d3_a_redelivery_after_a_restart_is_one_record() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let before = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        handle_push(&before, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    // the instance stops between the save and the ack; a new one starts from storage and gets the message again
    let after = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        handle_push(&after, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        f.record_count(E, "acme"),
        1,
        "the redelivery was stored again"
    );
    assert_eq!(after.len("acme"), 1);
}

#[tokio::test]
async fn d4_two_instances_given_the_same_message_store_it_once() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let a = ProtoState::resume(E, key()).await.unwrap();
    let b = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        handle_push(&a, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    // A stored it a while before B gets it (not in the same second, which would make B's copy look identical)
    f.db.lock()
        .unwrap()
        .docs
        .get_mut(&crate::fake_firestore::records_doc(E, "acme", 0))
        .unwrap()["submitted_at"] = serde_json::json!({"integerValue": "1"});
    assert_eq!(
        handle_push(&b, &pushed("m-1", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        f.record_count(E, "acme"),
        1,
        "the second instance stored it again"
    );
}

#[tokio::test]
async fn d5_a_direct_post_repeated_with_its_idempotency_key_is_one_record() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    let (s1, b1) = post_tx(&s, Some("order-42")).await;
    let (s2, b2) = post_tx(&s, Some("order-42")).await;
    assert_eq!((s1, s2), (200, 200));
    assert_eq!(
        b1["index"], b2["index"],
        "the repeat was given another index"
    );
    assert_eq!(f.record_count(E, "acme"), 1, "the repeat was stored again");
}

#[tokio::test]
async fn d6_direct_posts_without_a_key_are_each_recorded() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(post_tx(&s, None).await.0, 200);
    assert_eq!(post_tx(&s, None).await.0, 200);
    assert_eq!(f.record_count(E, "acme"), 2);
}

#[tokio::test]
async fn d7_after_a_failed_save_the_partners_later_messages_wait_unprocessed() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    let sub = FakeSubscriber::default();
    sub.push_with_id("ack-1", "m-1", &inner("first"));
    sub.push_with_id("ack-2", "m-2", &inner("second"));
    // every attempt of the first save fails, then writes work again
    f.db.lock().unwrap().fail_record_writes = 3;
    drain_and_process(&s, &sub, 10).await.unwrap();
    assert_eq!(
        f.record_count(E, "acme"),
        0,
        "a later message was stored before the failed one"
    );
    assert!(
        sub.acked.lock().unwrap().is_empty(),
        "a message was acknowledged"
    );
}
