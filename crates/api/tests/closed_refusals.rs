//! Every handler that reads a JSON body or a query string answers one it cannot read with a fixed word for its class, never
//! the extractor's own text, which quotes the caller's values and names fields. Each route below gets a wrong-typed value
//! under a real field name (plus a field of its own), and the refusal must keep the status the route gives today and hold
//! nothing of the request and none of the parser's wording. Synthetic secrets only; one test, because the secrets are
//! process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::Request;
use axum::Router;
use entropa_api::transparency_proto::{router as proto_router, ProtoState};
use tower::ServiceExt;

const ADMIN: &str = "admin-test-secret-0123456789-closed";
const SESSION: &str = "customer-session-secret-0123456789-closed";

async fn answer(
    app: Router,
    method: &str,
    uri: &str,
    auth: Option<String>,
    body: &str,
) -> (u16, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// One route: its name, the app, method, uri, credential, body, the field named in it, today's status and the word.
struct Case {
    route: &'static str,
    app: Router,
    method: &'static str,
    uri: &'static str,
    auth: Option<String>,
    body: &'static str,
    field: &'static str,
    status: u16,
    word: &'static str,
}

#[tokio::test]
async fn cr1_every_json_and_query_refusal_is_a_fixed_word_that_echoes_nothing() {
    std::env::set_var("ENTROPA_ADMIN_SECRET", ADMIN);
    std::env::set_var("ENTROPA_CUSTOMER_SESSION_SECRET", SESSION);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let admin = Some(format!("Bearer {ADMIN}"));
    let customer = Some(format!(
        "Bearer {}",
        entropa_api::dashboard::auth::sign_session("acme", now + 3600, SESSION)
    ));
    let dash = || entropa_api::dashboard::router::<()>();
    let adm = || entropa_api::admin_router::<()>();
    let proto = || proto_router(ProtoState::with_partner_keys(&[]));
    let cases = vec![
        Case {
            route: "dashboard login request",
            app: dash(),
            method: "POST",
            uri: "/api/dashboard/login/request",
            auth: None,
            body: r#"{"email": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "email",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "dashboard login verify",
            app: dash(),
            method: "POST",
            uri: "/api/dashboard/login/verify",
            auth: None,
            body: r#"{"email": "a@example.test", "code": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "code",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "dashboard contact",
            app: dash(),
            method: "POST",
            uri: "/api/dashboard/contact",
            auth: customer.clone(),
            body: r#"{"message": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "message",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "admin create partner",
            app: adm(),
            method: "POST",
            uri: "/api/admin/partners",
            auth: admin.clone(),
            body: r#"{"display_name": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "display_name",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "admin update partner",
            app: adm(),
            method: "POST",
            uri: "/api/admin/partners/acme",
            auth: admin.clone(),
            body: r#"{"display_name": "A", "email": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "email",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "admin login",
            app: adm(),
            method: "POST",
            uri: "/api/admin/login",
            auth: None,
            body: r#"{"secret": 4242424242, "zq_field_name": "zq-value"}"#,
            field: "secret",
            status: 422,
            word: "bad_fields",
        },
        Case {
            route: "chain query",
            app: proto(),
            method: "GET",
            uri: "/api/chain/acme?limit=4242424242zq&zq_field_name=zq-value",
            auth: None,
            body: "",
            field: "limit",
            status: 400,
            word: "bad_query",
        },
        Case {
            route: "push query",
            app: proto(),
            method: "POST",
            uri: "/internal/pubsub-push?zq_field_name=zq-value",
            auth: None,
            body: "{}",
            field: "token",
            status: 400,
            word: "bad_query",
        },
    ];
    let mut wrong = Vec::new();
    for Case {
        route,
        app,
        method,
        uri,
        auth,
        body,
        field,
        status,
        word,
    } in cases
    {
        let (s, b) = answer(app, method, uri, auth, body).await;
        let echoed: Vec<&str> = [
            field,
            "4242424242",
            "zq_field_name",
            "zq-value",
            "invalid",
            "expected",
            "missing",
            "`",
        ]
        .into_iter()
        .filter(|x| b.contains(x))
        .collect();
        if s != status || b != word || !echoed.is_empty() {
            wrong.push(format!(
                "{route}: {s} {b:?} (want {status} {word:?}; echoes {echoed:?})"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of 8 routes:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
