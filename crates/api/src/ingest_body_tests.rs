//! A submission whose body cannot be read as one is refused with 400 and one fixed word for its class, never the JSON
//! parser's own text: that text quotes the caller's values ("invalid type: integer `4242424242`") and names fields, and a
//! refusal must not echo the request. The classes: bad_json (not valid JSON), bad_fields (valid JSON, not a submission),
//! not_json (not sent as application/json).

use super::*;
use crate::partner_directory::FakePartnerDirectory;
use crate::pubsub::FakePublisher;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

fn state() -> IngestState<FakePublisher, FakePartnerDirectory> {
    IngestState {
        publisher: Arc::new(FakePublisher::default()),
        directory: Arc::new(FakePartnerDirectory {
            partners: vec![PartnerRecord {
                slug: "acme".to_string(),
                display_name: "Acme".to_string(),
                email: String::new(),
                api_key_hash: crate::admin::crypto::hash_key("test-key-123"),
                notes: String::new(),
            }],
        }),
        rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        clock: {
            let t = std::time::Instant::now();
            Arc::new(move || t)
        },
    }
}

async fn refusal(body: &str, content_type: Option<&str>) -> (u16, String) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/tx")
        .header("authorization", "Bearer test-key-123");
    if let Some(c) = content_type {
        req = req.header("content-type", c);
    }
    let resp = router(state())
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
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
async fn ib1_a_body_that_is_not_json_is_refused_with_bad_json() {
    let (status, body) = refusal(r#"{"payload": "zq-value-1", "#, Some("application/json")).await;
    echoes_nothing(&body, &["zq-value-1"]);
    assert_eq!((status, body.as_str()), (400, "bad_json"));
}

#[tokio::test]
async fn ib2_a_value_of_the_wrong_type_is_refused_without_quoting_it() {
    let (status, body) = refusal(
        r#"{"payload": 4242424242, "zq_field_name": "zq-value-2"}"#,
        Some("application/json"),
    )
    .await;
    echoes_nothing(&body, &["4242424242", "zq_field_name", "zq-value-2"]);
    assert_eq!((status, body.as_str()), (400, "bad_fields"));
}

#[tokio::test]
async fn ib3_a_submission_without_its_payload_is_refused_without_naming_fields() {
    let (status, body) = refusal(
        r#"{"zq_field_name": "zq-value-3", "label": ["zq-value-4"]}"#,
        Some("application/json"),
    )
    .await;
    echoes_nothing(&body, &["zq_field_name", "zq-value-3", "zq-value-4"]);
    assert_eq!((status, body.as_str()), (400, "bad_fields"));
}

#[tokio::test]
async fn ib4_a_body_not_sent_as_json_is_refused_with_not_json() {
    let (status, body) = refusal(r#"{"payload": "zq-value-5"}"#, Some("text/zq-type")).await;
    echoes_nothing(&body, &["zq-value-5", "zq-type"]);
    assert_eq!((status, body.as_str()), (400, "not_json"));
    let (status, body) = refusal(r#"{"payload": "zq-value-5"}"#, None).await;
    assert_eq!((status, body.as_str()), (400, "not_json"));
}
