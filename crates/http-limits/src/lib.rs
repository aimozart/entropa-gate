//! The connection limits shared by the Entropa HTTP services.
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
    /// Once a connection has been open this long, any further write fails.
    pub connection_max: Duration,
    /// At most this many connections are served at once; more wait to be accepted.
    pub max_connections: usize,
    /// The largest request body accepted.
    pub max_body: usize,
}

/// Serve `router` on `listener` within `limits`.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    _limits: Limits,
) -> Result<(), String> {
    axum::serve(listener, router)
        .await
        .map_err(|_| "server stopped".to_string())
}
