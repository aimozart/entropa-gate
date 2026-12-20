//! The admin login: the service refuses to start with a short admin secret, and failed admin credentials are limited per
//! client (the login form, the bearer header and the session cookie alike), with a bounded table and a fixed window.
//! Synthetic secrets and documentation addresses only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_api::{
    admin_router, admin_secret_at_start, LoginLimiter, ADMIN_FAIL_WINDOW_SECS, ADMIN_MAX_FAILS,
    MIN_ADMIN_SECRET_CHARS,
};
use tower::ServiceExt;

const SECRET: &str = "admin-test-secret-0123456789";

#[test]
fn al1_the_service_refuses_to_start_with_an_admin_secret_under_16_characters() {
    assert_eq!(MIN_ADMIN_SECRET_CHARS, 16);
    let short = "fifteen-chars-x";
    assert_eq!(short.chars().count(), 15);
    let e = admin_secret_at_start(Some(short)).expect_err("a 15-character secret must be refused");
    assert!(
        !e.contains(short),
        "the error must not hold the secret: {e}"
    );
    assert!(e.contains("16"), "the error names the minimum: {e}");
    // 16 characters start
    assert_eq!(admin_secret_at_start(Some("sixteen-chars-xx")), Ok(()));
    // no secret, or a blank one: the admin panel stays off, the service starts
    assert_eq!(admin_secret_at_start(None), Ok(()));
    assert_eq!(admin_secret_at_start(Some("   ")), Ok(()));
    // characters are counted, not bytes: 15 two-byte letters are still too short
    assert!(admin_secret_at_start(Some(&"é".repeat(15))).is_err());
}

#[test]
fn al2_failures_are_limited_per_client_in_a_fixed_window_with_a_bounded_table() {
    let t = 1_800_000_000u64;
    let l = LoginLimiter::new(5, 900, 3);
    for i in 0..5 {
        assert!(l.allowed("a", t + i), "failure {i} still allowed");
        l.failed("a", t + i);
    }
    assert!(
        !l.allowed("a", t + 5),
        "the sixth try in the window is refused"
    );
    assert!(l.allowed("b", t + 5), "another client is not limited");
    // a success of another client does not reset this one
    l.succeeded("b");
    assert!(!l.allowed("a", t + 6));
    // still refused just before the window ends, allowed once it has
    assert!(!l.allowed("a", t + 899));
    assert!(l.allowed("a", t + 900));
    // the table never holds more than its cap
    for k in 0..10 {
        l.failed(&format!("k{k}"), t + 1000);
    }
    assert!(l.len() <= 3, "len {}", l.len());
    assert_eq!((ADMIN_MAX_FAILS, ADMIN_FAIL_WINDOW_SECS), (5, 900));
}

fn login(client: &str, secret: &str) -> Request<Body> {
    Request::post("/api/admin/login")
        .header("content-type", "application/json")
        .header("x-forwarded-for", client)
        .body(Body::from(format!(r#"{{"secret":"{secret}"}}"#)))
        .unwrap()
}
fn explorer(client: &str, header: (&str, String)) -> Request<Body> {
    Request::get("/internal-explorer")
        .header("x-forwarded-for", client)
        .header(header.0, header.1)
        .body(Body::empty())
        .unwrap()
}
async fn status(r: Request<Body>) -> (StatusCode, Option<String>) {
    let resp = admin_router::<()>().oneshot(r).await.unwrap();
    let cookie = resp
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().to_string());
    (resp.status(), cookie)
}

#[tokio::test]
async fn al3_the_limit_holds_for_the_login_form_the_bearer_header_and_the_session_cookie() {
    std::env::set_var("ENTROPA_ADMIN_SECRET", SECRET);
    // the login form: five wrong secrets, then the right one from the same client is refused
    let a = "203.0.113.11";
    for _ in 0..ADMIN_MAX_FAILS {
        assert_eq!(
            status(login(a, "wrong-secret-wrong-secret")).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        status(login(a, SECRET)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // another client logs in, and gets a session cookie
    let (s, cookie) = status(login("203.0.113.12", SECRET)).await;
    assert_eq!(s, StatusCode::OK);
    let session = cookie.unwrap().split(';').next().unwrap().to_string();
    // the session cookie: five wrong cookies, then the good one from the same client is refused
    let c = "203.0.113.13";
    for _ in 0..ADMIN_MAX_FAILS {
        let bad = (
            "cookie",
            "entropa_admin_session=admin.9999999999.00".to_string(),
        );
        assert_eq!(status(explorer(c, bad)).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        status(explorer(c, ("cookie", session.clone()))).await.0,
        StatusCode::NOT_FOUND,
        "a client over the limit is refused even with a good cookie"
    );
    assert_eq!(
        status(explorer("203.0.113.14", ("cookie", session)))
            .await
            .0,
        StatusCode::OK
    );
    // the bearer header: the same
    let e = "203.0.113.15";
    for _ in 0..ADMIN_MAX_FAILS {
        let bad = (
            "authorization",
            "Bearer wrong-secret-wrong-secret".to_string(),
        );
        assert_eq!(status(explorer(e, bad)).await.0, StatusCode::NOT_FOUND);
    }
    let good = ("authorization", format!("Bearer {SECRET}"));
    assert_eq!(
        status(explorer(e, good.clone())).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(explorer("203.0.113.16", good)).await.0,
        StatusCode::OK
    );
}
