//! The customer dashboard's login routes are limited per client: at most 10 requests a minute to each route from one client
//! key (the rightmost forwarded address outside Google's own ranges, else the connection's address); the next is answered 429
//! with a body that names no account. Documentation addresses and synthetic emails only; no GCP project is configured, so no
//! request leaves the process.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

async fn post(route: &str, client: &str, body: &str) -> (StatusCode, String) {
    let app = entropa_api::dashboard::router::<()>();
    let r = app
        .oneshot(
            Request::post(route)
                .header("content-type", "application/json")
                .header("x-forwarded-for", client)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status();
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn eleventh_is_429(route: &str, client: &str, other: &str, body: &str) {
    for i in 0..10 {
        let (s, _) = post(route, client, body).await;
        assert_ne!(
            s,
            StatusCode::TOO_MANY_REQUESTS,
            "{route}: request {i} was limited"
        );
    }
    let (s, text) = post(route, client, body).await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "{route}: the 11th request in a minute was not limited"
    );
    assert!(
        !text.contains("example.com"),
        "the refusal names the account: {text}"
    );
    let (s, _) = post(route, other, body).await;
    assert_ne!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "{route}: another client was limited"
    );
}

#[tokio::test]
async fn dl1_login_request_is_limited_to_10_a_minute_per_client() {
    eleventh_is_429(
        "/api/dashboard/login/request",
        "203.0.113.7",
        "203.0.113.8",
        r#"{"email":"someone@example.com"}"#,
    )
    .await;
}

#[tokio::test]
async fn dl2_login_verify_is_limited_to_10_a_minute_per_client() {
    eleventh_is_429(
        "/api/dashboard/login/verify",
        "198.51.100.7",
        "198.51.100.8",
        r#"{"email":"someone@example.com","code":"000000"}"#,
    )
    .await;
}
