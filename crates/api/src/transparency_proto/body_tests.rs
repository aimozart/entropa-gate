//! The direct post (`/api/tx`) refuses a body it cannot read as a submission with 400 and one fixed word for its class,
//! never the JSON parser's own text, which quotes the caller's values and names fields: bad_json (not valid JSON),
//! bad_fields (valid JSON, not a submission), not_json (not sent as application/json). Loopback stand-in only.

use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use entropa_core::pqc::Probe;
use tower::ServiceExt;

async fn refusal(body: &str, content_type: Option<&str>) -> (u16, String) {
    let f = FakeFirestore::start().await;
    f.db.lock().unwrap().docs.insert(
        "partners/acme".to_string(),
        serde_json::json!({
            "email": {"stringValue": "acme@example.test"},
            "api_key_hash": {"stringValue": crate::admin::crypto::hash_key("k-acme")},
        }),
    );
    let s = ProtoState::resume("e", Probe::from_signing_key_hex(&"11".repeat(32)).unwrap())
        .await
        .unwrap();
    let mut req = axum::http::Request::post("/api/tx").header("authorization", "Bearer k-acme");
    if let Some(c) = content_type {
        req = req.header("content-type", c);
    }
    let resp = super::router(s)
        .oneshot(req.body(axum::body::Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// nothing of the request, and none of the parser's wording, is in the refusal
fn echoes_nothing(body: &str, input: &[&str]) {
    for s in input.iter().chain(&[
        "payload",
        "partner",
        "label",
        "invalid type",
        "line 1",
        "column",
        "expected",
        "`",
    ]) {
        assert!(!body.contains(s), "the refusal echoes {s:?}: {body:?}");
    }
}

#[tokio::test]
async fn tb1_a_body_that_is_not_json_is_refused_with_bad_json() {
    let (status, body) = refusal(r#"{"payload": "zq-value-1", "#, Some("application/json")).await;
    echoes_nothing(&body, &["zq-value-1"]);
    assert_eq!((status, body.as_str()), (400, "bad_json"));
}

#[tokio::test]
async fn tb2_a_value_of_the_wrong_type_is_refused_without_quoting_it() {
    let (status, body) = refusal(
        r#"{"payload": "x", "partner": 4242424242, "zq_field_name": "zq-value-2"}"#,
        Some("application/json"),
    )
    .await;
    echoes_nothing(&body, &["4242424242", "zq_field_name", "zq-value-2"]);
    assert_eq!((status, body.as_str()), (400, "bad_fields"));
}

#[tokio::test]
async fn tb3_a_submission_without_its_payload_is_refused_without_naming_fields() {
    let (status, body) = refusal(
        r#"{"zq_field_name": "zq-value-3", "label": ["zq-value-4"]}"#,
        Some("application/json"),
    )
    .await;
    echoes_nothing(&body, &["zq_field_name", "zq-value-3", "zq-value-4"]);
    assert_eq!((status, body.as_str()), (400, "bad_fields"));
}

#[tokio::test]
async fn tb4_a_body_not_sent_as_json_is_refused_with_not_json() {
    let (status, body) = refusal(r#"{"payload": "zq-value-5"}"#, Some("text/zq-type")).await;
    echoes_nothing(&body, &["zq-value-5", "zq-type"]);
    assert_eq!((status, body.as_str()), (400, "not_json"));
    let (status, body) = refusal(r#"{"payload": "zq-value-5"}"#, None).await;
    assert_eq!((status, body.as_str()), (400, "not_json"));
}
