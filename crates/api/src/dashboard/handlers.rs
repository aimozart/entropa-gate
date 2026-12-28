//! HTTP handlers for the customer dashboard's login flow and authenticated
//! actions.

use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use super::auth::{generate_login_code, new_session_for, verify_session, LOGIN_CODE_TTL_SECS};
use super::store::{save_login_code, verify_and_consume_login_code};
use crate::admin::model::PartnerRecord;

/// Unix seconds now; `None` when the clock does not read, and then logins and sessions are refused.
fn now_secs() -> Option<u64> {
    crate::clock::wall_secs()
}

fn session_secret() -> Option<String> {
    crate::secret::usable_secret(std::env::var("ENTROPA_CUSTOMER_SESSION_SECRET").ok())
}

#[derive(Clone)]
pub(crate) struct CustomerSlug(pub String);

#[derive(Clone)]
pub(crate) struct CustomerSession {
    slug: String,
    account: Option<String>,
}

impl CustomerSession {
    /// The partner this session was made for, or 401: a session names one account, so it opens nothing once that account
    /// is gone, even when a later partner has the same slug.
    pub(crate) async fn partner(&self) -> Result<PartnerRecord, StatusCode> {
        match crate::admin::store::get_partner_account(&self.slug).await {
            Some((p, account)) if self.account.as_deref() == Some(account.as_str()) => Ok(p),
            _ => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

/// What a session signs: the slug and the account it was made for.
fn subject(slug: &str, account: &str) -> String {
    format!("{slug}~{account}")
}

#[derive(Deserialize)]
pub(crate) struct LoginRequestBody {
    email: String,
}

/// The one answer to every login request, whatever happens to it.
fn login_request_answer() -> Json<serde_json::Value> {
    Json(json!({"ok": true, "message": "If that email has an Entropa account, a code was sent."}))
}

/// Starts `work` in the background and answers at once with [`login_request_answer`], so the answer's timing does not
/// depend on the work.
async fn answer_then_run<F>(work: F) -> Json<serde_json::Value>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(work);
    login_request_answer()
}

/// Login requests whose background work may run at once.
pub(crate) const MAX_BACKGROUND: usize = 64;

/// The one answer to a refused login request or check (too many at once, or too many from one client); names no account.
fn slow_down() -> axum::response::Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error": "slow down"})),
    )
        .into_response()
}

/// [`answer_then_run`], unless [`MAX_BACKGROUND`] login requests' work is still running: then nothing is started and the
/// answer is 429.
async fn answer_then_run_bounded<F>(work: F) -> axum::response::Response
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    static SLOTS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let slots =
        SLOTS.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_BACKGROUND)));
    let Ok(slot) = slots.clone().try_acquire_owned() else {
        return slow_down();
    };
    answer_then_run(async move {
        work.await;
        drop(slot);
    })
    .await
    .into_response()
}

/// Requests to each login route one client may make in a window.
pub(crate) const LOGIN_ROUTE_MAX: u32 = 10;
/// The window of [`LOGIN_ROUTE_MAX`], in seconds.
pub(crate) const LOGIN_ROUTE_WINDOW_SECS: u64 = 60;

/// Counts the request against `limiter` under the client's key (as the admin panel keys clients) and answers 429 once the
/// client is past [`LOGIN_ROUTE_MAX`] in the window.
async fn limited(
    limiter: &crate::LoginLimiter,
    headers: &HeaderMap,
    conn: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    request: Request,
    next: Next,
) -> axum::response::Response {
    let key = crate::admin::limit::client_of(headers, conn.map(|c| c.0 .0));
    // a clock that does not read refuses: the window cannot be judged
    let Some(now) = now_secs() else {
        return slow_down();
    };
    if !limiter.allowed(&key, now) {
        return slow_down();
    }
    limiter.failed(&key, now);
    next.run(request).await
}

fn route_limiter(
    cell: &'static std::sync::OnceLock<crate::LoginLimiter>,
) -> &'static crate::LoginLimiter {
    cell.get_or_init(|| {
        crate::LoginLimiter::new(
            LOGIN_ROUTE_MAX,
            LOGIN_ROUTE_WINDOW_SECS,
            crate::admin::limit::ADMIN_MAX_TRACKED,
        )
    })
}

/// The per-client limit of `POST /api/dashboard/login/request`.
pub(crate) async fn limit_login_request(
    headers: HeaderMap,
    conn: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    request: Request,
    next: Next,
) -> axum::response::Response {
    static L: std::sync::OnceLock<crate::LoginLimiter> = std::sync::OnceLock::new();
    limited(route_limiter(&L), &headers, conn, request, next).await
}

/// The per-client limit of `POST /api/dashboard/login/verify`.
pub(crate) async fn limit_login_verify(
    headers: HeaderMap,
    conn: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    request: Request,
    next: Next,
) -> axum::response::Response {
    static L: std::sync::OnceLock<crate::LoginLimiter> = std::sync::OnceLock::new();
    limited(route_limiter(&L), &headers, conn, request, next).await
}

/// `POST /api/dashboard/login/request` -- always returns the same response, at once, whether or not the email belongs to
/// a real customer: the account lookup, the code save and the email run after the answer, so neither the body nor the
/// timing can be used to enumerate registered customers.
pub(crate) async fn login_request(
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<LoginRequestBody>,
) -> impl IntoResponse {
    let email = body.email.trim().to_string();
    answer_then_run_bounded(async move {
        let Some(partner) = crate::admin::store::find_partner_by_email(&email).await else {
            return;
        };
        let Some(now) = now_secs() else {
            return;
        };
        let code = generate_login_code();
        let code_hash = crate::admin::crypto::hash_key(&code);
        if save_login_code(&email, &code_hash, &partner.slug, now).await {
            crate::gmail::send_email(
                &email,
                "Your Entropa login code",
                &format!(
                    "Your login code is {code}. It expires in {} minutes.",
                    LOGIN_CODE_TTL_SECS / 60
                ),
            )
            .await;
        }
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct LoginVerifyBody {
    email: String,
    code: String,
}

/// `POST /api/dashboard/login/verify` -- exchanges a correct code for a
/// session token. Fails closed (503) if the session secret isn't configured,
/// same posture as the admin panel's own auth.
pub(crate) async fn login_verify(
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<LoginVerifyBody>,
) -> axum::response::Response {
    let Some(secret) = session_secret() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "dashboard login is not configured yet"})),
        )
            .into_response();
    };
    // a clock that does not read refuses: at time 0 no code looks expired
    let Some(now) = now_secs() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "the server clock does not read"})),
        )
            .into_response();
    };
    match verify_and_consume_login_code(&body.email, &body.code, now).await {
        // the account is the one that has this address now: a code sent before a cancel must not open a later partner
        // that took the same slug
        Some(slug) => match crate::admin::store::get_partner_account(&slug).await {
            Some((p, account))
                if p.email.trim().to_lowercase() == body.email.trim().to_lowercase() =>
            {
                let token = new_session_for(&subject(&slug, &account), now, &secret);
                Json(json!({"session_token": token})).into_response()
            }
            _ => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "that code is wrong or has expired"})),
            )
                .into_response(),
        },
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "that code is wrong or has expired"})),
        )
            .into_response(),
    }
}

/// The customer a request's bearer session belongs to, if it carries a valid, unexpired one signed with `secret`.
pub(crate) fn session_slug(headers: &HeaderMap, secret: &str) -> Option<String> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;
    verify_session(token, secret, now_secs()?)
}

/// Gates every `/api/dashboard/{me,regenerate-key,contact}` route behind a
/// valid bearer session token, inserting the authenticated slug into request
/// extensions for handlers to read -- a customer can only ever act on their
/// own account, never one supplied via a path/body parameter.
pub(crate) async fn require_customer_session(
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    let Some(secret) = session_secret() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "").into_response();
    };
    let Some(signed) = session_slug(&headers, &secret) else {
        return (StatusCode::UNAUTHORIZED, "").into_response();
    };
    let session = match signed.split_once('~') {
        Some((slug, account)) => CustomerSession {
            slug: slug.to_string(),
            account: Some(account.to_string()),
        },
        None => CustomerSession {
            slug: signed,
            account: None,
        },
    };
    request.extensions_mut().insert(session);
    next.run(request).await
}

pub(crate) async fn me(
    axum::extract::Extension(session): axum::extract::Extension<CustomerSession>,
) -> axum::response::Response {
    match session.partner().await {
        Ok(p) => Json(json!({
            "slug": p.slug,
            "display_name": p.display_name,
        }))
        .into_response(),
        Err(refused) => refused.into_response(),
    }
}

pub(crate) async fn regenerate_key(
    axum::extract::Extension(session): axum::extract::Extension<CustomerSession>,
) -> axum::response::Response {
    let slug = match session.partner().await {
        Ok(p) => p.slug,
        Err(refused) => return refused.into_response(),
    };
    match crate::admin::store::regenerate_key_for(&slug).await {
        Some((_, raw_key)) => Json(json!({
            "raw_key": raw_key,
            "note": "Shown once — copy it now. The previous key stops working immediately.",
        }))
        .into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct ContactBody {
    message: String,
}

pub(crate) async fn contact(
    axum::extract::Extension(session): axum::extract::Extension<CustomerSession>,
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<ContactBody>,
) -> axum::response::Response {
    let partner = match session.partner().await {
        Ok(p) => p,
        Err(refused) => return refused.into_response(),
    };
    let slug = partner.slug.clone();
    let sent = crate::gmail::send_email(
        "aimozart@entropa.space",
        &format!(
            "Entropa Dashboard — {slug} — {}",
            body.message.chars().take(40).collect::<String>()
        ),
        &format!(
            "From dashboard customer: {slug} ({})\n\n{}",
            partner.email, body.message
        ),
    )
    .await;
    if sent {
        Json(json!({"ok": true})).into_response()
    } else {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "could not send — email aimozart@entropa.space directly"})),
        )
            .into_response()
    }
}

#[cfg(test)]
mod login_timing_tests {
    //! The login request's answer never waits on the account lookup, the code save or the email, so its timing and body
    //! are the same for a known and an unknown email.
    use super::*;

    #[tokio::test]
    async fn t1_the_answer_does_not_wait_for_the_work() {
        let started = std::time::Instant::now();
        let answer = answer_then_run(std::future::pending::<()>()).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(answer.0, login_request_answer().0);
    }

    #[tokio::test]
    async fn t2_the_work_still_runs_after_the_answer() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = answer_then_run(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = tx.send(());
        })
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("the work ran")
            .unwrap();
    }

    #[tokio::test]
    async fn t4_at_most_64_login_requests_work_at_once_and_the_next_is_answered_429() {
        for i in 0..MAX_BACKGROUND {
            let r = answer_then_run_bounded(std::future::pending::<()>()).await;
            assert_eq!(r.status(), StatusCode::OK, "request {i}");
        }
        let r = answer_then_run_bounded(std::future::pending::<()>()).await;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn t3_the_answer_names_no_outcome() {
        let body = login_request_answer().0.to_string();
        assert!(
            body.contains("If that email has an Entropa account"),
            "{body}"
        );
    }
}

/// A customer session is refused while the wall clock does not read (before 1970 or failing): read as time 0, every
/// session would look unexpired.
#[cfg(test)]
mod clock_fail_closed_tests {
    use super::*;
    use crate::clock::test_clock;

    const SECRET: &str = "a-customer-session-secret-long-enough-0123456789";

    fn bearer(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h
    }

    #[test]
    fn tm2_a_customer_session_is_refused_while_the_wall_clock_does_not_read() {
        test_clock::reset();
        let real = crate::clock::now_secs();
        let expired = bearer(&new_session_for("acme", real - 3 * 86_400, SECRET));
        let fresh = bearer(&new_session_for("acme", real, SECRET));
        assert_eq!(session_slug(&expired, SECRET), None);
        assert_eq!(session_slug(&fresh, SECRET).as_deref(), Some("acme"));
        test_clock::set_wall(Some(None));
        let (old_taken, fresh_taken) =
            (session_slug(&expired, SECRET), session_slug(&fresh, SECRET));
        test_clock::reset();
        assert_eq!(
            old_taken, None,
            "an expired session was taken while the clock does not read"
        );
        assert_eq!(
            fresh_taken, None,
            "a session was taken while the clock does not read"
        );
    }
}
