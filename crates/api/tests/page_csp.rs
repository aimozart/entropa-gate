//! Every HTML page the transparency service serves (the admin UI, the record pages and their not-found page) carries a
//! Content-Security-Policy that allows no inline script except by hash, no plugins, no base or form targets and no
//! framing. The internal explorer page is checked in its own test binary (it needs the admin secret). Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod csp_rules;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_api::transparency_proto::{router, ProtoState};
use tower::ServiceExt;

async fn get(
    state: &ProtoState,
    path: &str,
) -> (StatusCode, Option<String>, Option<String>, String) {
    let resp = router(state.clone())
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let h = |n: &str| {
        resp.headers()
            .get(n)
            .map(|v| v.to_str().unwrap().to_string())
    };
    let (ctype, csp) = (h("content-type"), h("content-security-policy"));
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        ctype,
        csp,
        String::from_utf8_lossy(&body).to_string(),
    )
}

#[tokio::test]
async fn cs1_every_html_page_carries_a_strict_csp() {
    let state = ProtoState::with_partner_keys(&[("acme-test-key", "acme")]);
    let added = router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tx")
                .header("content-type", "application/json")
                .header("authorization", "Bearer acme-test-key")
                .body(Body::from(r#"{"payload":"a record"}"#))
                .unwrap(),
        )
        .await
        .unwrap()
        .status();
    assert!(added.is_success(), "setup: a record is added ({added})");
    for (path, expect) in [
        ("/admin", StatusCode::OK),
        ("/admin/login", StatusCode::OK),
        ("/admin/new", StatusCode::OK),
        ("/admin/acme", StatusCode::OK),
        ("/block/acme/0", StatusCode::OK),
        ("/block/acme/99", StatusCode::NOT_FOUND),
        ("/block/nobody/0", StatusCode::NOT_FOUND),
    ] {
        let (status, ctype, csp, html) = get(&state, path).await;
        assert_eq!(status, expect, "setup: {path}");
        assert!(
            ctype.as_deref().unwrap_or("").starts_with("text/html"),
            "setup: {path} is a page"
        );
        csp_rules::check(&html, csp.as_deref(), path);
    }
}
