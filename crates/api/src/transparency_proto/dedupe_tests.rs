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

/// A direct post with the given body (and Idempotency-Key), answered as (status, body text).
async fn post_body(s: &ProtoState, idempotency_key: &str, body: &'static str) -> (u16, String) {
    let req = axum::http::Request::post("/api/tx")
        .header("authorization", "Bearer k-acme")
        .header("content-type", "application/json")
        .header("idempotency-key", idempotency_key);
    let resp = super::router(s.clone())
        .oneshot(req.body(axum::body::Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let text = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&text).into_owned())
}

const REUSED: &str = "this idempotency key was used for a different submission";

#[tokio::test]
async fn d8_the_same_idempotency_key_with_a_different_body_is_refused_and_records_nothing() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(post_body(&s, "order-7", r#"{"payload":"x"}"#).await.0, 200);
    let (status, text) = post_body(&s, "order-7", r#"{"payload":"y"}"#).await;
    assert_eq!(status, 409, "{text}");
    assert_eq!(text, REUSED);
    assert_eq!(f.record_count(E, "acme"), 1, "the second body was stored");
    assert_eq!(s.len("acme"), 1, "the second body joined the tree");
}

/// The service records an encoding of the parsed fields (payload, label), not the request's bytes: the same fields in another
/// order are the same submission. The payload is an opaque string, so a payload whose own JSON is reordered is another one.
#[tokio::test]
async fn d9_the_same_fields_in_another_order_are_the_same_submission() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    let (s1, b1) = post_body(&s, "order-8", r#"{"payload":"x","label":"l"}"#).await;
    let (s2, b2) = post_body(&s, "order-8", r#"{"label":"l","payload":"x"}"#).await;
    assert_eq!((s1, s2), (200, 200), "{b2}");
    let index =
        |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap_or_default()["index"].clone();
    assert_eq!(index(&b1), index(&b2), "the repeat was given another index");
    assert_eq!(f.record_count(E, "acme"), 1);
    let (s3, b3) = post_body(&s, "order-9", r#"{"payload":"{\"a\":1,\"b\":2}"}"#).await;
    let (s4, b4) = post_body(&s, "order-9", r#"{"payload":"{\"b\":2,\"a\":1}"}"#).await;
    assert_eq!((s3, s4), (200, 409), "{b3} {b4}");
    assert_eq!(f.record_count(E, "acme"), 2);
}

#[tokio::test]
async fn d10_after_a_restart_the_same_key_with_a_different_body_is_refused() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(post_body(&s, "order-10", r#"{"payload":"x"}"#).await.0, 200);
    let again = ProtoState::resume(E, key()).await.unwrap();
    let (status, text) = post_body(&again, "order-10", r#"{"payload":"y"}"#).await;
    assert_eq!((status, text.as_str()), (409, REUSED));
    assert_eq!(f.record_count(E, "acme"), 1);
}

#[tokio::test]
async fn d11_a_second_instance_given_the_same_key_with_a_different_body_refuses_it() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let a = ProtoState::resume(E, key()).await.unwrap();
    let b = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(post_body(&a, "order-11", r#"{"payload":"x"}"#).await.0, 200);
    let (status, text) = post_body(&b, "order-11", r#"{"payload":"y"}"#).await;
    assert_eq!((status, text.as_str()), (409, REUSED));
    assert_eq!(f.record_count(E, "acme"), 1);
}

/// A queued message is answered 200 whatever happens to it, or Pub/Sub would redeliver it forever: one whose id was stored
/// with another body is dropped (counted by class), never recorded.
#[tokio::test]
async fn d12_a_queued_message_whose_id_was_stored_with_another_body_is_dropped() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let s = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        handle_push(&s, &pushed("m-12", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        handle_push(&s, &pushed("m-12", "b")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        handle_push(&s, &pushed("m-12", "a")).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(f.record_count(E, "acme"), 1);
    assert_eq!(
        s.dropped_messages("id_reused"),
        1,
        "the reused id was not counted as a drop"
    );
}

/// A tree wiped by one instance and written again by another: an instance still holding the old tree must judge a repeat
/// by the record that is stored now, not by its own copy.
#[tokio::test]
async fn d13_an_instance_holding_a_wiped_tree_does_not_answer_from_it() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let stale = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        post_body(&stale, "order-12", r#"{"payload":"old"}"#)
            .await
            .0,
        200
    );
    let wiping = ProtoState::resume(E, key()).await.unwrap();
    assert!(wiping.delete_partner_tree("acme").await);
    let fresh = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        post_body(&fresh, "order-13", r#"{"payload":"new"}"#)
            .await
            .0,
        200
    );
    let (status, text) = post_body(&stale, "order-13", r#"{"payload":"old"}"#).await;
    assert_eq!((status, text.as_str()), (409, REUSED));
    assert_eq!(f.record_count(E, "acme"), 1);
}

/// A new submission to an instance still holding a wiped tree takes the next index of the STORED tree: the wiped records
/// are not counted, and no gap is left in the new tree.
#[tokio::test]
async fn d14_an_instance_holding_a_wiped_tree_appends_after_the_stored_records() {
    let f = FakeFirestore::start().await;
    seeded(&f);
    let stale = ProtoState::resume(E, key()).await.unwrap();
    for (id, body) in [
        ("order-14", r#"{"payload":"a"}"#),
        ("order-15", r#"{"payload":"b"}"#),
    ] {
        assert_eq!(post_body(&stale, id, body).await.0, 200);
    }
    let wiping = ProtoState::resume(E, key()).await.unwrap();
    assert!(wiping.delete_partner_tree("acme").await);
    let fresh = ProtoState::resume(E, key()).await.unwrap();
    assert_eq!(
        post_body(&fresh, "order-16", r#"{"payload":"c"}"#).await.0,
        200
    );
    let (status, text) = post_body(&stale, "order-17", r#"{"payload":"d"}"#).await;
    assert_eq!(status, 200, "{text}");
    let index = serde_json::from_str::<serde_json::Value>(&text).unwrap()["index"].clone();
    assert_eq!(index, 1, "appended after records that were wiped");
    assert_eq!(
        stale.len("acme"),
        2,
        "the wiped records are still in the tree"
    );
}
