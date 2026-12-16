//! `POST /api/tx` on the transparency service: only a partner's own API key can add a record, and only to that partner's
//! tree; the partner is the key's, never one the body names. Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_api::transparency_proto::{router, ProtoState};
use tower::ServiceExt;

fn state() -> ProtoState {
    ProtoState::with_partner_keys(&[("acme-test-key", "acme"), ("globex-test-key", "globex")])
}

async fn post_tx(state: &ProtoState, key: Option<&str>, body: &str) -> StatusCode {
    let mut b = Request::builder()
        .method("POST")
        .uri("/api/tx")
        .header("content-type", "application/json");
    if let Some(k) = key {
        b = b.header("authorization", format!("Bearer {k}"));
    }
    router(state.clone())
        .oneshot(b.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
        .status()
}

async fn chain_len(state: &ProtoState, partner: &str) -> usize {
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/api/chain/{partner}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.as_array().map(Vec::len))
        .unwrap_or(0)
}

#[tokio::test]
async fn t1_a_submission_without_a_key_is_refused_and_writes_nothing() {
    let s = state();
    let code = post_tx(&s, None, r#"{"partner":"acme","payload":"forged"}"#).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(chain_len(&s, "acme").await, 0);
}

#[tokio::test]
async fn t2_an_unknown_key_is_refused_and_writes_nothing() {
    let s = state();
    let code = post_tx(&s, Some("guessed-key"), r#"{"payload":"forged"}"#).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(chain_len(&s, "acme").await, 0);
}

#[tokio::test]
async fn t3_a_key_cannot_write_into_another_partners_tree() {
    let s = state();
    let code = post_tx(
        &s,
        Some("acme-test-key"),
        r#"{"partner":"globex","payload":"x"}"#,
    )
    .await;
    assert!(code.is_client_error(), "{code}");
    assert_eq!(chain_len(&s, "globex").await, 0);
    assert_eq!(chain_len(&s, "acme").await, 0);
}

#[tokio::test]
async fn t4_a_partner_key_writes_into_its_own_tree_without_naming_it() {
    let s = state();
    assert_eq!(
        post_tx(&s, Some("acme-test-key"), r#"{"payload":"real"}"#).await,
        StatusCode::OK
    );
    assert_eq!(
        post_tx(
            &s,
            Some("acme-test-key"),
            r#"{"partner":"acme","payload":"real-2"}"#
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(chain_len(&s, "acme").await, 2);
    assert_eq!(chain_len(&s, "globex").await, 0);
}

#[tokio::test]
async fn t5_a_state_with_no_partner_keys_refuses_every_submission() {
    let s = ProtoState::new();
    let code = post_tx(&s, Some("acme-test-key"), r#"{"payload":"x"}"#).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}
