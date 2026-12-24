//! Extractors whose refusal is a fixed word: the JSON and query extractors' own text quotes the caller's values and names
//! fields, and a refusal never echoes the request. The status of each refusal is the extractor's own (unchanged).

use axum::extract::{FromRequest, FromRequestParts, Json, Query, Request};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};

/// A JSON body, refused with [`crate::ingest::body_refusal`]'s word for its class.
pub(crate) struct ClosedJson<T>(pub T);

impl<T, S> FromRequest<S> for ClosedJson<T>
where
    Json<T>: FromRequest<S, Rejection = axum::extract::rejection::JsonRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(ClosedJson(v)),
            Err(r) => Err((r.status(), crate::ingest::body_refusal(&r)).into_response()),
        }
    }
}

/// A query string, refused with the word `bad_query`.
pub(crate) struct ClosedQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for ClosedQuery<T>
where
    Query<T>: FromRequestParts<S, Rejection = axum::extract::rejection::QueryRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(v)) => Ok(ClosedQuery(v)),
            Err(r) => Err((r.status(), "bad_query").into_response()),
        }
    }
}
