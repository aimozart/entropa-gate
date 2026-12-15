//! Fail-closed auth for every `/admin/*` route — the deliberate opposite of
//! `/api/tx`'s fail-open default (see `admin/mod.rs`'s module doc for why).

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;

pub(crate) const SESSION_COOKIE: &str = "entropa_admin_session";

/// Pure, testable auth check: does `headers` carry a bearer token matching
/// `configured_secret`? If `configured_secret` is `None` (env var unset), this
/// **always returns `false`** — fail-closed, never fail-open, regardless of what's
/// in the request.
///
/// Accepts either an `Authorization: Bearer <secret>` header (API clients, curl,
/// Postman) or a session cookie set by `/admin/login` (a real browser login flow) —
/// both are checked against the exact same configured secret, so there's only one
/// credential to manage, just two ways to present it.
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
                    .is_some_and(|v| crate::secret::secret_eq(v.as_bytes(), secret.as_bytes()))
            })
        })
}

pub(crate) fn unauthorized_404() -> axum::response::Response {
    (StatusCode::NOT_FOUND, "").into_response()
}

/// Axum middleware: gate every `/admin/*` route behind `check_admin_auth`. 404s
/// (not 401/403) on failure — doesn't reveal that an admin panel exists at all to
/// an unauthenticated caller.
pub(crate) async fn require_admin_auth(
    headers: HeaderMap,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let configured = crate::secret::usable_secret(std::env::var("ENTROPA_ADMIN_SECRET").ok());
    if check_admin_auth(&headers, configured.as_deref()) {
        next.run(request).await
    } else {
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
            NOW + ADMIN_SESSION_TTL_SECS
        ));
        assert!(!admin_session_valid(
            &v,
            "correct-secret",
            NOW + ADMIN_SESSION_TTL_SECS + 1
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
