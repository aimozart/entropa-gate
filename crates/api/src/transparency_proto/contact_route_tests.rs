//! The transparency service does not serve the public contact form: that form lives only in its own service, which limits
//! what each client and all clients together can send. Loopback stand-in only.

use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use entropa_core::pqc::Probe;
use tower::ServiceExt;

#[tokio::test]
async fn ct1_the_transparency_router_has_no_contact_form() {
    let _f = FakeFirestore::start().await;
    let s = ProtoState::resume("e", Probe::spawn()).await.unwrap();
    // a body the form would refuse before sending anything, so no email is ever attempted
    let resp = super::router(s)
        .oneshot(
            axum::http::Request::post("/api/contact")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"name":"","email":"x","message":""}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
}
