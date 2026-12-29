//! The connection limits shared by the Entropa HTTP services, and the one way they serve a router.
//!
//! A connection carries one request (no keep-alive). The header block and the body each have a time limit, the body a
//! size limit, a write that makes no progress ends the connection, a connection past its age cannot be written to, and
//! only so many are served at once.
mod timed_io;

use axum::Router;
use std::time::Duration;

/// The limits on a served connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// A client must send a request's whole header block within this.
    pub header: Duration,
    /// A request body must arrive within this.
    pub body: Duration,
    /// A write to the client that makes no progress for this long ends the connection.
    pub write_idle: Duration,
    /// Once a connection has been open this long, any further write fails. This age limit does not itself stop a handler
    /// that is still working. A client that hangs up does: the handler is dropped where it is waiting.
    pub connection_max: Duration,
    /// At most this many connections are served at once; more wait to be accepted.
    pub max_connections: usize,
    /// The largest request body accepted.
    pub max_body: usize,
}

/// A write without progress for this long ends a connection, unless a service says otherwise.
pub const WRITE_IDLE: Duration = Duration::from_secs(5);

impl Limits {
    /// Header 10 s, body 30 s, write stall 5 s, and a connection age of their sum (45 s).
    pub fn new(header: Duration, body: Duration, max_connections: usize, max_body: usize) -> Self {
        Limits {
            header,
            body,
            write_idle: WRITE_IDLE,
            connection_max: header.saturating_add(body).saturating_add(WRITE_IDLE),
            max_connections,
            max_body,
        }
    }

    /// The limits of the API services, from `ENTROPA_HTTP_HEADER_TIMEOUT_SECS` (10), `ENTROPA_HTTP_BODY_TIMEOUT_SECS`
    /// (30) and `ENTROPA_HTTP_MAX_CONNECTIONS` (128); a value that is not a positive whole number keeps the default.
    pub fn api_from_env() -> Self {
        let num = |k: &str, default: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(default)
        };
        Limits::new(
            Duration::from_secs(num("ENTROPA_HTTP_HEADER_TIMEOUT_SECS", 10)),
            Duration::from_secs(num("ENTROPA_HTTP_BODY_TIMEOUT_SECS", 30)),
            usize::try_from(num("ENTROPA_HTTP_MAX_CONNECTIONS", 128)).unwrap_or(128),
            // the size the routes' own extractors accept
            2 * 1024 * 1024,
        )
    }
}

/// Serve `router` on `listener` within `limits`. Each request carries the peer's address as `ConnectInfo`.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    limits: Limits,
) -> Result<(), String> {
    let (body, max_body) = (limits.body, limits.max_body);
    let app = router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            body_in_time(req, next, body, max_body)
        },
    ));
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1)));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "server stopped".to_string())?;
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                // out of file handles and the like: wait a moment rather than spin
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let service = hyper_util::service::TowerToHyperService::new(
            app.clone()
                .layer(axum::Extension(axum::extract::ConnectInfo(peer))),
        );
        let stream = timed_io::TimedIo::new(stream, limits.write_idle, limits.connection_max);
        let header = limits.header;
        tokio::spawn(async move {
            let _slot = slot;
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(header)
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Reads the whole request body within `limit` before the route sees it: a body that stops arriving gets 408, one over
/// the size cap 413 (as before), any other body read failure 400.
async fn body_in_time(
    req: axum::extract::Request,
    next: axum::middleware::Next,
    limit: Duration,
    max_body: usize,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (parts, body) = req.into_parts();
    match tokio::time::timeout(limit, axum::body::to_bytes(body, max_body)).await {
        Err(_) => (
            axum::http::StatusCode::REQUEST_TIMEOUT,
            "{\"error\":\"timeout\"}",
        )
            .into_response(),
        Ok(Err(e)) => {
            let too_large = std::error::Error::source(&e)
                .is_some_and(|s| s.is::<http_body_util::LengthLimitError>())
                || e.into_inner().is::<http_body_util::LengthLimitError>();
            if too_large {
                (
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                    "{\"error\":\"too large\"}",
                )
                    .into_response()
            } else {
                (
                    axum::http::StatusCode::BAD_REQUEST,
                    "{\"error\":\"bad request\"}",
                )
                    .into_response()
            }
        }
        Ok(Ok(bytes)) => {
            next.run(axum::extract::Request::from_parts(
                parts,
                axum::body::Body::from(bytes),
            ))
            .await
        }
    }
}
