//! A path value a route cannot read is answered with a fixed word, never with the extractor's own text, which quotes the
//! value. The status is the extractor's own (unchanged).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::Request;
use entropa_api::transparency_proto::{router as proto_router, ProtoState};
use tower::ServiceExt;

#[tokio::test]
async fn cr3_a_path_refusal_is_a_fixed_word_that_echoes_nothing() {
    let mut wrong = Vec::new();
    for uri in [
        "/api/receipt/acme/4242424242zq",
        "/block/acme/4242424242zq",
        "/api/chain/%FF",
    ] {
        let resp = proto_router(ProtoState::with_partner_keys(&[]))
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        if (status, text.as_ref()) != (400, "bad_path") {
            wrong.push(format!("{uri}: {status} {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
