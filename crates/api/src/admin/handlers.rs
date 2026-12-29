//! HTTP handlers for the partner-management JSON API and admin login.

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use super::auth::{admin_session_cookie, now_secs, unauthorized_404};
use super::crypto::{generate_key, hash_key, slugify};
use super::model::PartnerRecord;
use super::store::{
    create_partner, get_partner, get_partner_to_change, list_partners, partner_json,
    regenerate_key_for, save_partner, Created,
};

pub(crate) async fn api_list_partners() -> impl IntoResponse {
    let partners = list_partners().await;
    Json(json!({
        "partners": partners.iter().map(partner_json).collect::<Vec<_>>()
    }))
}

pub(crate) async fn api_get_partner(
    crate::refusal::ClosedPath(slug): crate::refusal::ClosedPath<String>,
) -> axum::response::Response {
    match get_partner(&slug).await {
        Some(p) => Json(partner_json(&p)).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct NewPartnerRequest {
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    notes: String,
}

pub(crate) async fn api_create_partner(
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<NewPartnerRequest>,
) -> impl IntoResponse {
    let slug = slugify(&body.display_name);
    let raw_key = generate_key();
    let record = PartnerRecord {
        slug: slug.clone(),
        display_name: body.display_name,
        email: body.email,
        api_key_hash: hash_key(&raw_key),
        notes: body.notes,
    };
    match create_partner(&record).await {
        Created::Done => {}
        Created::Exists => {
            return (StatusCode::CONFLICT, Json(json!({"error": "exists"}))).into_response()
        }
        Created::Failed => {
            return (StatusCode::BAD_GATEWAY, Json(json!({"error": "not saved"}))).into_response()
        }
    }
    Json(json!({
        "partner": partner_json(&record),
        "raw_key": raw_key,
        "note": "Raw key shown once — copy it now, it is not recoverable from this panel again. \
                 To actually gate /api/tx with it, add it to ENTROPA_API_KEYS and redeploy.",
    }))
    .into_response()
}

/// `POST /api/admin/partners/{slug}/regenerate-key` — issues a fresh key when a
/// customer reports losing theirs (the one real gap in the never-store-plaintext
/// design: nobody, including us, can recover a lost key, only replace it). The old
/// key's hash is overwritten, so it stops authenticating immediately.
pub(crate) async fn api_regenerate_key(
    crate::refusal::ClosedPath(slug): crate::refusal::ClosedPath<String>,
) -> axum::response::Response {
    let Some((p, raw_key)) = regenerate_key_for(&slug).await else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
    };
    Json(json!({
        "partner": partner_json(&p),
        "raw_key": raw_key,
        "note": "Raw key shown once — copy it now. The previous key stops working immediately.",
    }))
    .into_response()
}

// The admin-only cancel endpoint used to live here, marking a partner
// `Canceled` and leaving their record (and shared-log data) in place forever.
// Superseded 2026-08-26 by a real wipe -- see
// `transparency_proto::admin_cancel_and_wipe`, which needs `ProtoState` (to
// delete the partner's private tree) and so lives where that state is
// concretely available, rather than here.

#[derive(Deserialize)]
pub(crate) struct GmailSearchQuery {
    q: String,
    #[serde(default = "default_max_results")]
    max: u32,
}

fn default_max_results() -> u32 {
    10
}

/// `GET /api/admin/gmail/search?q=...` — searches `aimozart@entropa.space`'s real
/// inbox via the same domain-wide-delegation service account `gmail.rs` sends
/// through, using the `gmail.readonly` scope. Admin-only (same fail-closed auth
/// as every other route in this panel) since this reads real customer/support
/// correspondence. Returns an empty list (not an error) if the readonly scope
/// hasn't been granted yet in the Workspace admin console — `gmail::search_recent`
/// fails soft, same posture as `send_email`.
pub(crate) async fn api_search_gmail(
    crate::refusal::ClosedQuery(query): crate::refusal::ClosedQuery<GmailSearchQuery>,
) -> axum::response::Response {
    let results = crate::gmail::search_recent(&query.q, query.max).await;
    Json(json!({
        "results": results.iter().map(|m| json!({
            "id": m.id,
            "subject": m.subject,
            "from": m.from,
            "date": m.date,
            "snippet": m.snippet,
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct UpdatePartnerRequest {
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    notes: String,
}

pub(crate) async fn api_update_partner(
    crate::refusal::ClosedPath(slug): crate::refusal::ClosedPath<String>,
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<UpdatePartnerRequest>,
) -> axum::response::Response {
    let Some((mut p, version)) = get_partner_to_change(&slug).await else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
    };
    p.display_name = body.display_name;
    p.email = body.email;
    p.notes = body.notes;
    if !save_partner(&p, &version).await {
        let error =
            "not confirmed as saved, or changed by someone else meanwhile: read the partner again";
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": error})),
        )
            .into_response();
    }
    Json(partner_json(&p)).into_response()
}

#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    secret: String,
}

pub(crate) async fn api_login(
    headers: axum::http::HeaderMap,
    conn: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    crate::refusal::ClosedJson(body): crate::refusal::ClosedJson<LoginRequest>,
) -> axum::response::Response {
    let Some(configured) = super::limit::long_enough(crate::secret::usable_secret(
        std::env::var("ENTROPA_ADMIN_SECRET").ok(),
    )) else {
        return unauthorized_404();
    };
    let key = super::limit::client_of(&headers, conn.map(|c| c.0 .0));
    // a clock that does not read refuses: a session signed at time 0 would carry a wrong expiry
    let Some(now) = now_secs() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "the server clock does not read"})),
        )
            .into_response();
    };
    let limiter = super::limit::limiter();
    if !limiter.allowed(&key, now) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "too many attempts"})),
        )
            .into_response();
    }
    if body.secret.is_empty()
        || !crate::secret::secret_eq(body.secret.as_bytes(), configured.as_bytes())
    {
        limiter.failed(&key, now);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "wrong secret"})),
        )
            .into_response();
    }
    limiter.succeeded(&key);
    let cookie = admin_session_cookie(&configured, now);
    (
        [(axum::http::header::SET_COOKIE, cookie)],
        Json(json!({"ok": true})),
    )
        .into_response()
}
