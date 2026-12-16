//! A record is in a partner's tree only once it is durably saved: a failed save leaves the tree, its checkpoint and the
//! next index exactly as they were, so no receipt ever covers a record that a restart would lose. Synthetic data only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_api::transparency_proto::{router, ProtoState};
use tower::ServiceExt;

fn state() -> ProtoState {
    ProtoState::with_partner_keys(&[("acme-test-key", "acme")])
}

async fn receipt_status(state: &ProtoState, index: usize) -> StatusCode {
    router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/api/receipt/acme/{index}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn p1_a_failed_save_leaves_the_tree_its_checkpoint_and_the_next_index_unchanged() {
    let s = state();
    assert_eq!(s.ingest("acme", b"first").await.unwrap(), 0);
    assert_eq!(s.saved_records("acme"), 1);
    s.fail_saves(true);
    assert!(s.ingest("acme", b"lost").await.is_err());
    assert_eq!(s.len("acme"), 1, "the unsaved record is in the tree");
    assert_eq!(s.saved_records("acme"), 1);
    // no receipt for the unsaved record, and the receipt for the saved one still verifies against the same checkpoint
    assert_eq!(receipt_status(&s, 1).await, StatusCode::NOT_FOUND);
    assert_eq!(receipt_status(&s, 0).await, StatusCode::OK);
    s.fail_saves(false);
    assert_eq!(
        s.ingest("acme", b"second").await.unwrap(),
        1,
        "the failed save used up an index"
    );
    assert_eq!(s.len("acme"), 2);
    assert_eq!(s.saved_records("acme"), 2);
}

#[tokio::test]
async fn p2_over_http_a_failed_save_is_an_error_and_the_chain_is_unchanged() {
    let s = state();
    s.fail_saves(true);
    let resp = router(s.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tx")
                .header("content-type", "application/json")
                .header("authorization", "Bearer acme-test-key")
                .body(Body::from(r#"{"payload":"never-saved"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_server_error(), "{}", resp.status());
    assert_eq!(s.len("acme"), 0);
    assert_eq!(receipt_status(&s, 0).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn p3_concurrent_submissions_to_one_partner_each_get_their_own_saved_index() {
    let s = state();
    let mut tasks = Vec::new();
    for i in 0..50 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            s.ingest("acme", format!("r{i}").as_bytes()).await.unwrap()
        }));
    }
    let mut got = Vec::new();
    for t in tasks {
        got.push(t.await.unwrap());
    }
    got.sort_unstable();
    assert_eq!(got, (0..50).collect::<Vec<_>>());
    assert_eq!(s.saved_records("acme"), 50);
    assert_eq!(s.len("acme"), 50);
}
