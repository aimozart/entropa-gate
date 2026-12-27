//! The dashboard export and the admin mail search answer a query string they cannot read with the fixed word, like every
//! other route (see `closed_refusals.rs`). Synthetic secrets only; one test, because the secrets are process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::Request;
use entropa_api::transparency_proto::{router as proto_router, ProtoState};
use tower::ServiceExt;

const ADMIN: &str = "admin-test-secret-0123456789-closed";
const SESSION: &str = "customer-session-secret-0123456789-closed";

#[tokio::test]
async fn cr2_the_export_and_mail_search_query_refusals_are_the_fixed_word() {
    std::env::set_var("ENTROPA_ADMIN_SECRET", ADMIN);
    std::env::set_var("ENTROPA_CUSTOMER_SESSION_SECRET", SESSION);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let customer = format!(
        "Bearer {}",
        entropa_api::dashboard::auth::sign_session("acme", now + 3600, SESSION)
    );
    let cases = [
        (
            "dashboard export",
            proto_router(ProtoState::with_partner_keys(&[])),
            "/api/dashboard/export?from=4242424242zq",
            customer,
        ),
        (
            "admin mail search",
            entropa_api::admin_router::<()>(),
            "/api/admin/gmail/search?q=a&max=4242424242zq",
            format!("Bearer {ADMIN}"),
        ),
    ];
    let mut wrong = Vec::new();
    for (route, app, uri, auth) in cases {
        let req = Request::builder()
            .uri(uri)
            .header("authorization", auth)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        if (status, text.as_ref()) != (400, "bad_query") {
            wrong.push(format!("{route}: {status} {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
