//! Fail-closed auth for every `/admin/*` route (see `admin/mod.rs`'s module doc for why).

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;

pub(crate) const SESSION_COOKIE: &str = "entropa_admin_session";
/// How long a signed admin session lasts, in seconds (the cookie's Max-Age is the same).
pub(crate) const ADMIN_SESSION_TTL_SECS: u64 = 86_400;
/// Kept apart from every other use of the admin secret: a value signed here is only ever an admin session.
const ADMIN_SESSION_DOMAIN: &[u8] = b"entropa-admin-session.v1\0";

fn admin_session_mac(secret: &str, expires_at: u64) -> Option<String> {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(ADMIN_SESSION_DOMAIN);
    mac.update(expires_at.to_string().as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// A signed admin session that ends `ADMIN_SESSION_TTL_SECS` after `now`: `admin.<expiry>.<mac>`, never the secret itself.
pub(crate) fn sign_admin_session(secret: &str, now: u64) -> String {
    let expires_at = now.saturating_add(ADMIN_SESSION_TTL_SECS);
    let mac = admin_session_mac(secret, expires_at).unwrap_or_default();
    format!("admin.{expires_at}.{mac}")
}

/// Whether `value` is an admin session signed with `secret` that has not expired at `now`.
/// Anything else (another shape, another secret, a changed expiry, the bare secret) is refused.
pub(crate) fn admin_session_valid(value: &str, secret: &str, now: u64) -> bool {
    if secret.trim().is_empty() {
        return false;
    }
    let mut parts = value.split('.');
    let (Some("admin"), Some(exp), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if exp.is_empty() || exp.len() > 20 || !exp.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(expires_at) = exp.parse::<u64>() else {
        return false;
    };
    if expires_at.to_string() != exp || now >= expires_at {
        return false;
    }
    admin_session_mac(secret, expires_at)
        .is_some_and(|want| crate::secret::secret_eq(mac.as_bytes(), want.as_bytes()))
}

/// The `Set-Cookie` value for a fresh admin session: signed and expiring, with the same flags as before.
pub(crate) fn admin_session_cookie(secret: &str, now: u64) -> String {
    format!(
        "{SESSION_COOKIE}={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={ADMIN_SESSION_TTL_SECS}",
        sign_admin_session(secret, now)
    )
}

/// Unix seconds now; `None` when the clock does not read, and then every session is refused.
pub(crate) fn now_secs() -> Option<u64> {
    crate::clock::wall_secs()
}

/// Pure, testable auth check: does `headers` carry a bearer token matching
/// `configured_secret`? If `configured_secret` is `None` (env var unset), this
/// **always returns `false`** — fail-closed, never fail-open, regardless of what's
/// in the request.
///
/// Accepts either an `Authorization: Bearer <secret>` header (API clients, curl,
/// Postman) or a session cookie set by `/admin/login` (a real browser login flow).
/// The cookie never holds the secret: it is a session signed with the secret that
/// expires (`admin_session_valid`); a cookie holding the secret itself is refused.
pub(crate) fn check_admin_auth(headers: &HeaderMap, configured_secret: Option<&str>) -> bool {
    // empty or blank counts as not configured: an empty credential must never match it
    let Some(secret) = configured_secret.filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    let bearer_ok = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| crate::secret::secret_eq(token.as_bytes(), secret.as_bytes()));
    if bearer_ok {
        return true;
    }
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|cookie_str| {
            cookie_str.split(';').any(|kv| {
                kv.trim()
                    .strip_prefix(&format!("{SESSION_COOKIE}="))
                    .is_some_and(|v| {
                        now_secs().is_some_and(|now| admin_session_valid(v, secret, now))
                    })
            })
        })
}

pub(crate) fn unauthorized_404() -> axum::response::Response {
    (StatusCode::NOT_FOUND, "").into_response()
}

/// Whether a request carries an admin credential at all (a bearer header or a session cookie): only those are counted as tries.
fn presents_credential(headers: &HeaderMap) -> bool {
    headers.contains_key(axum::http::header::AUTHORIZATION)
        || headers
            .get_all(axum::http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|c| c.contains(&format!("{SESSION_COOKIE}=")))
}

/// Axum middleware: gate every `/admin/*` route behind `check_admin_auth`. 404s
/// (not 401/403) on failure — doesn't reveal that an admin panel exists at all to
/// an unauthenticated caller. A client over the failure limit (see `limit`) is refused
/// without its credential being checked; a wrong credential counts as a failure.
pub(crate) async fn require_admin_auth(
    headers: HeaderMap,
    conn: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let configured = super::limit::long_enough(crate::secret::usable_secret(
        std::env::var("ENTROPA_ADMIN_SECRET").ok(),
    ));
    let key = super::limit::client_of(&headers, conn.map(|c| c.0 .0));
    // a clock that does not read refuses: neither the failure window nor a session expiry can be judged
    let Some(now) = now_secs() else {
        return unauthorized_404();
    };
    let limiter = super::limit::limiter();
    if !limiter.allowed(&key, now) {
        return unauthorized_404();
    }
    if check_admin_auth(&headers, configured.as_deref()) {
        next.run(request).await
    } else {
        if presents_credential(&headers) {
            limiter.failed(&key, now);
        }
        unauthorized_404()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- signed admin session (the cookie never holds the secret) ----
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn the_login_cookie_never_contains_the_secret_and_keeps_its_flags() {
        let c = admin_session_cookie("correct-secret", NOW);
        assert!(!c.contains("correct-secret"), "{c}");
        for flag in [
            "HttpOnly",
            "Secure",
            "SameSite=Strict",
            "Path=/",
            &format!("Max-Age={ADMIN_SESSION_TTL_SECS}"),
        ] {
            assert!(c.contains(flag), "{c} lacks {flag}");
        }
        assert!(c.starts_with(&format!("{SESSION_COOKIE}=")), "{c}");
    }

    #[test]
    fn a_signed_session_is_accepted_until_it_expires() {
        let v = sign_admin_session("correct-secret", NOW);
        assert!(admin_session_valid(&v, "correct-secret", NOW));
        assert!(admin_session_valid(
            &v,
            "correct-secret",
            NOW + ADMIN_SESSION_TTL_SECS - 1
        ));
        assert!(!admin_session_valid(
            &v,
            "correct-secret",
            NOW + ADMIN_SESSION_TTL_SECS + 1
        ));
    }

    #[test]
    fn a_session_is_refused_from_its_expiry_second_on() {
        // like the capability tokens (refused when now >= expiry): the expiry second is not inside the session
        let v = sign_admin_session("correct-secret", NOW);
        assert!(admin_session_valid(
            &v,
            "correct-secret",
            NOW + ADMIN_SESSION_TTL_SECS - 1
        ));
        assert!(!admin_session_valid(
            &v,
            "correct-secret",
            NOW + ADMIN_SESSION_TTL_SECS
        ));
    }

    #[test]
    fn an_altered_or_foreign_session_is_refused() {
        let v = sign_admin_session("correct-secret", NOW);
        assert!(!admin_session_valid(&v, "other-secret", NOW));
        let longer = v.replacen('.', &format!(".{}", 9), 1);
        assert!(!admin_session_valid(&longer, "correct-secret", NOW));
        let mut flipped = v.clone().into_bytes();
        let last = flipped.len() - 1;
        flipped[last] = if flipped[last] == b'0' { b'1' } else { b'0' };
        assert!(!admin_session_valid(
            &String::from_utf8(flipped).unwrap(),
            "correct-secret",
            NOW
        ));
        for junk in ["", ".", "..", "admin", "admin.1", "admin.x.y", "a.b.c.d"] {
            assert!(
                !admin_session_valid(junk, "correct-secret", NOW),
                "{junk:?}"
            );
        }
    }

    #[test]
    fn an_old_style_cookie_holding_the_secret_is_refused() {
        assert!(!admin_session_valid(
            "correct-secret",
            "correct-secret",
            NOW
        ));
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}=correct-secret").parse().unwrap(),
        );
        assert!(!check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn a_fresh_signed_session_cookie_passes_the_middleware_check() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!(
                "{SESSION_COOKIE}={}; other=ignored",
                sign_admin_session("correct-secret", now)
            )
            .parse()
            .unwrap(),
        );
        assert!(check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn an_empty_or_blank_configured_secret_never_authenticates() {
        // a secret that is set but empty (or only spaces) must count as not configured: otherwise an empty bearer token or
        // an empty session cookie would match it
        for configured in ["", " ", "   "] {
            for bearer in ["Bearer ", "Bearer  ", "Bearer    "] {
                let mut h = HeaderMap::new();
                h.insert(axum::http::header::AUTHORIZATION, bearer.parse().unwrap());
                assert!(
                    !check_admin_auth(&h, Some(configured)),
                    "{configured:?} {bearer:?}"
                );
            }
            for cookie in [
                format!("{SESSION_COOKIE}="),
                format!("{SESSION_COOKIE}={configured}"),
            ] {
                let mut h = HeaderMap::new();
                h.insert(axum::http::header::COOKIE, cookie.parse().unwrap());
                assert!(
                    !check_admin_auth(&h, Some(configured)),
                    "{configured:?} {cookie:?}"
                );
            }
        }
    }

    #[test]
    fn auth_fails_closed_when_secret_is_unconfigured() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer anything-at-all".parse().unwrap(),
        );
        // Even a request that "looks right" must fail if no secret is configured —
        // this is the one place fail-open would be actively dangerous.
        assert!(!check_admin_auth(&headers, None));
    }

    #[test]
    fn auth_rejects_wrong_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer wrong-token".parse().unwrap(),
        );
        assert!(!check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn auth_rejects_missing_header() {
        assert!(!check_admin_auth(&HeaderMap::new(), Some("correct-secret")));
    }

    #[test]
    fn auth_accepts_correct_bearer_token() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer correct-secret".parse().unwrap(),
        );
        assert!(check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn auth_refuses_session_cookie_equal_to_the_secret() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}=correct-secret; other=ignored")
                .parse()
                .unwrap(),
        );
        assert!(!check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn auth_rejects_wrong_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}=wrong-value").parse().unwrap(),
        );
        assert!(!check_admin_auth(&headers, Some("correct-secret")));
    }

    #[test]
    fn auth_cookie_also_fails_closed_when_secret_unconfigured() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}=anything").parse().unwrap(),
        );
        assert!(!check_admin_auth(&headers, None));
    }
}

/// An admin session is refused while the wall clock does not read (before 1970 or failing): read as time 0, every session
/// would look unexpired.
#[cfg(test)]
mod clock_fail_closed_tests {
    use super::*;
    use crate::clock::test_clock;

    const SECRET: &str = "an-admin-secret-long-enough-for-these-tests-0123456789";

    fn with_cookie(set_cookie: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        let pair = set_cookie.split(';').next().unwrap();
        h.insert(axum::http::header::COOKIE, pair.parse().unwrap());
        h
    }

    #[test]
    fn tm1_an_admin_session_is_refused_while_the_wall_clock_does_not_read() {
        test_clock::reset();
        let real = crate::clock::now_secs();
        let expired = with_cookie(&admin_session_cookie(
            SECRET,
            real - 2 * ADMIN_SESSION_TTL_SECS,
        ));
        let fresh = with_cookie(&admin_session_cookie(SECRET, real));
        assert!(!check_admin_auth(&expired, Some(SECRET)));
        assert!(check_admin_auth(&fresh, Some(SECRET)));
        test_clock::set_wall(Some(None));
        let (old_taken, fresh_taken) = (
            check_admin_auth(&expired, Some(SECRET)),
            check_admin_auth(&fresh, Some(SECRET)),
        );
        test_clock::reset();
        assert!(
            !old_taken,
            "an expired admin session was taken while the clock does not read"
        );
        assert!(
            !fresh_taken,
            "an admin session was taken while the clock does not read"
        );
    }
}
