//! One tenant never takes over another: a partner name already in use is refused at creation, and a session made for a
//! cancelled partner opens nothing of a later partner with the same name. Loopback stand-in only.

use super::state::ProtoState;
use crate::fake_firestore::FakeFirestore;
use axum::body::Body;
use axum::http::Request;
use entropa_core::pqc::Probe;
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN: &str = "tenant-test-admin-secret-0123456789";
const SESSION: &str = "tenant-test-session-secret-0123456789";

async fn start() -> (FakeFirestore, ProtoState) {
    std::env::set_var("ENTROPA_ADMIN_SECRET", ADMIN);
    std::env::set_var("ENTROPA_CUSTOMER_SESSION_SECRET", SESSION);
    let f = FakeFirestore::start().await;
    let s = ProtoState::resume("e", Probe::spawn()).await.unwrap();
    (f, s)
}

async fn send(s: &ProtoState, method: &str, uri: &str, auth: &str, body: Value) -> (u16, Value) {
    let r = super::router(s.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {auth}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = r.status().as_u16();
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn create(s: &ProtoState, name: &str, email: &str) -> u16 {
    let body = json!({"display_name": name, "email": email});
    send(s, "POST", "/api/admin/partners", ADMIN, body).await.0
}

/// A session got the way a customer gets one: a login code, then the verify route.
async fn log_in(s: &ProtoState, email: &str, slug: &str) -> String {
    let now = crate::clock::wall_secs().unwrap();
    let hash = crate::admin::crypto::hash_key("123456");
    assert!(crate::dashboard::save_login_code(email, &hash, slug, now).await);
    let body = json!({"email": email, "code": "123456"});
    let (code, answer) = send(s, "POST", "/api/dashboard/login/verify", "", body).await;
    assert_eq!(code, 200, "login");
    answer["session_token"].as_str().unwrap().to_string()
}

fn stored_email(f: &FakeFirestore, slug: &str) -> Value {
    f.db.lock().unwrap().docs[&format!("partners/{slug}")]["email"]["stringValue"].clone()
}

#[tokio::test]
async fn tn1_a_name_that_gives_a_slug_in_use_is_refused_and_replaces_nothing() {
    let (f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    assert_eq!(create(&s, "ACME, Corp!", "second@example.test").await, 409);
    assert_eq!(stored_email(&f, "acme-corp"), "first@example.test");
}

#[tokio::test]
async fn tn2_an_old_session_opens_nothing_of_a_later_partner_with_the_same_name() {
    let (f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    let old = log_in(&s, "first@example.test", "acme-corp").await;
    let export = "/api/dashboard/export";
    assert_eq!(send(&s, "GET", export, &old, Value::Null).await.0, 200);
    let cancel = "/api/admin/partners/acme-corp/cancel";
    assert_eq!(send(&s, "POST", cancel, ADMIN, Value::Null).await.0, 200);
    assert_eq!(create(&s, "Acme Corp", "third@example.test").await, 200);
    let s = ProtoState::resume("e", Probe::spawn()).await.unwrap(); // the service restarts
    for (method, uri) in [
        ("GET", "/api/dashboard/me"),
        ("GET", export),
        ("POST", "/api/dashboard/regenerate-key"),
        ("POST", "/api/dashboard/cancel"),
    ] {
        let code = send(&s, method, uri, &old, Value::Null).await.0;
        assert_eq!(code, 401, "{method} {uri}");
    }
    assert_eq!(stored_email(&f, "acme-corp"), "third@example.test");
}

#[tokio::test]
async fn tn3_a_login_code_sent_before_a_cancel_does_not_open_a_later_partner_with_the_same_name() {
    let (_f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    let now = crate::clock::wall_secs().unwrap();
    let hash = crate::admin::crypto::hash_key("123456");
    assert!(crate::dashboard::save_login_code("first@example.test", &hash, "acme-corp", now).await);
    let cancel = "/api/admin/partners/acme-corp/cancel";
    assert_eq!(send(&s, "POST", cancel, ADMIN, Value::Null).await.0, 200);
    assert_eq!(create(&s, "Acme Corp", "third@example.test").await, 200);
    let body = json!({"email": "first@example.test", "code": "123456"});
    let (code, _) = send(&s, "POST", "/api/dashboard/login/verify", "", body).await;
    assert_eq!(code, 401);
}

#[tokio::test]
async fn tn4_a_session_still_works_after_the_key_and_the_record_are_rewritten() {
    let (_f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    let session = log_in(&s, "first@example.test", "acme-corp").await;
    let regenerate = "/api/dashboard/regenerate-key";
    assert_eq!(
        send(&s, "POST", regenerate, &session, Value::Null).await.0,
        200
    );
    let update = json!({"display_name": "Acme", "email": "first@example.test", "notes": ""});
    let (code, _) = send(&s, "POST", "/api/admin/partners/acme-corp", ADMIN, update).await;
    assert_eq!(code, 200);
    assert_eq!(
        send(&s, "GET", "/api/dashboard/me", &session, Value::Null)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn tn5_a_login_matches_the_address_the_way_the_code_was_addressed() {
    let (_f, s) = start().await;
    assert_eq!(create(&s, "Umlaut", "Ärger@Example.test").await, 200);
    let session = log_in(&s, " ärger@example.test ", "umlaut").await;
    assert_eq!(
        send(&s, "GET", "/api/dashboard/me", &session, Value::Null)
            .await
            .0,
        200
    );
}

type Fields = Option<Value>;

/// Send a request that rewrites the partner's record, and change the stored record after the request has read it and
/// before its write is applied. Returns the answer's code and the record as it is afterwards.
async fn change_under(
    f: &FakeFirestore,
    s: &ProtoState,
    (uri, auth, body): (&str, &str, Value),
    change: impl FnOnce(Fields) -> Fields,
) -> (u16, Fields) {
    let doc = "partners/acme-corp";
    let (arrived, release) = f.hold_writes();
    let between = async {
        arrived.notified().await;
        let mut db = f.db.lock().unwrap();
        db.hold_writes = None;
        let old = db.docs.remove(doc);
        if let Some(new) = change(old) {
            db.docs.insert(doc.to_string(), new);
        }
        release.notify_one();
    };
    let ((code, _), ()) = tokio::join!(send(s, "POST", uri, auth, body), between);
    let stored = f.db.lock().unwrap().docs.get(doc).cloned();
    (code, stored)
}

fn an_update() -> Value {
    json!({"display_name": "Acme", "email": "new@example.test", "notes": "n"})
}

#[tokio::test]
async fn tn6_a_partner_wiped_while_its_record_is_rewritten_does_not_come_back() {
    let (f, s) = start().await;
    let mut wrong = Vec::new();
    for route in ["dashboard key", "admin key", "admin update"] {
        assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
        let session = log_in(&s, "first@example.test", "acme-corp").await;
        let request = match route {
            "dashboard key" => (
                "/api/dashboard/regenerate-key",
                session.as_str(),
                Value::Null,
            ),
            "admin key" => (
                "/api/admin/partners/acme-corp/regenerate-key",
                ADMIN,
                Value::Null,
            ),
            _ => ("/api/admin/partners/acme-corp", ADMIN, an_update()),
        };
        let (code, stored) = change_under(&f, &s, request, |_| None).await;
        if code == 200 || stored.is_some() {
            wrong.push(format!("{route}: {code}, back: {}", stored.is_some()));
        }
        f.db.lock().unwrap().docs.remove("partners/acme-corp");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn tn7_a_later_partner_with_the_same_slug_keeps_its_own_key_and_address() {
    let (f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    let session = log_in(&s, "first@example.test", "acme-corp").await;
    let key = (
        "/api/dashboard/regenerate-key",
        session.as_str(),
        Value::Null,
    );
    let later = json!({
        "display_name": {"stringValue": "Acme Corp"},
        "email": {"stringValue": "third@example.test"},
        "api_key_hash": {"stringValue": "33"},
        "notes": {"stringValue": ""},
        "account_id": {"stringValue": "another account"},
    });
    let (code, stored) = change_under(&f, &s, key, |_| Some(later.clone())).await;
    assert_eq!(
        stored,
        Some(later),
        "the later partner's record was changed"
    );
    assert_ne!(code, 200);
}

#[tokio::test]
async fn tn8_an_update_does_not_put_back_a_key_that_was_replaced_meanwhile() {
    let (f, s) = start().await;
    assert_eq!(create(&s, "Acme Corp", "first@example.test").await, 200);
    let update = ("/api/admin/partners/acme-corp", ADMIN, an_update());
    let (code, stored) = change_under(&f, &s, update, |old| {
        let mut new = old.unwrap();
        new["api_key_hash"] = json!({"stringValue": "a newer key"});
        Some(new)
    })
    .await;
    let stored = stored.unwrap();
    assert_eq!(stored["api_key_hash"]["stringValue"], "a newer key");
    assert_ne!(code, 200, "answered as saved: {stored}");
}
