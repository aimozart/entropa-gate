//! The serverless ingest: the same operations over HTTP, for Cloud Run (one instance, one writer).
//! Access control is the platform's (private service, caller identity); the body is never echoed.

use crate::{
    export_council, export_decisions, export_evidence, log, log_council, log_evidence, node_signer,
    verify, verify_council, verify_evidence,
};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use std::path::PathBuf;
use std::sync::Arc;

const MAX_BODY: usize = 2 * 1024 * 1024;

type Shared = Arc<(PathBuf, tokio::sync::Mutex<()>)>;

async fn decision(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || log(&dir, &body)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            format!("{{\"error\":{}}}", serde_json::Value::String(e)),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{\"error\":\"internal\"}".to_string(),
        ),
    }
}

async fn evidence(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || log_evidence(&dir, &body)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            format!("{{\"error\":{}}}", serde_json::Value::String(e)),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{\"error\":\"internal\"}".to_string(),
        ),
    }
}

async fn verify_evidence_all(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || verify_evidence(&dir)).await {
        Ok(Ok(t)) => (StatusCode::OK, t),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_ai(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || export_decisions(&dir)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn council(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || log_council(&dir, &body)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            format!("{{\"error\":{}}}", serde_json::Value::String(e)),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "{\"error\":\"internal\"}".to_string(),
        ),
    }
}

async fn verify_council_all(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || verify_council(&dir)).await {
        Ok(Ok(v)) => (StatusCode::OK, v),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_co(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || export_council(&dir)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_ev(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || export_evidence(&dir)).await {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn pubkey(State(s): State<Shared>) -> (StatusCode, String) {
    match node_signer(&s.0) {
        Ok(p) => (StatusCode::OK, p.pubkey_hex()),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "no key".to_string()),
    }
}

async fn verify_all(State(s): State<Shared>) -> (StatusCode, String) {
    let _guard = s.1.lock().await;
    let dir = s.0.clone();
    match tokio::task::spawn_blocking(move || verify(&dir)).await {
        Ok(Ok(t)) => (StatusCode::OK, t),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

/// Serve until the process is stopped. A stale `.lock` left by a crashed instance is cleared first:
/// the service runs with one instance, so no other writer exists.
pub fn run(dir: PathBuf) -> Result<(), String> {
    let _ = std::fs::remove_file(dir.join("ledger").join(".lock"));
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8080);
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0".to_string());
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/decision", post(decision))
        .route("/v1/verify", get(verify_all))
        .route("/v1/pubkey", get(pubkey))
        .route("/v1/evidence", post(evidence))
        .route("/v1/evidence/verify", get(verify_evidence_all))
        .route("/v1/export", get(export_ai))
        .route("/v1/evidence/export", get(export_ev))
        .route("/v1/council", post(council))
        .route("/v1/council/verify", get(verify_council_all))
        .route("/v1/council/export", get(export_co))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new((dir, tokio::sync::Mutex::new(()))));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "no runtime".to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
            .await
            .map_err(|_| "cannot bind".to_string())?;
        axum::serve(linger::LingerListener::new(listener), app)
            .await
            .map_err(|_| "server stopped".to_string())
    })
}

/// The close after an answer, so that an early refusal (413, a body over the limit) reaches the client. A server that closes
/// with request bytes still unread makes its system answer them with a reset, and a client that is still sending may then
/// drop the answer it already received (Windows does). So when the connection ends, the server first closes its sending side
/// (the answer is complete), then takes and discards what the client still sends, within bounds, and only then closes. Past
/// any bound it closes at once, as before: a client may then still see a reset.
mod linger {
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tokio::time::{sleep, Instant, Sleep};

    /// At most this many bytes are taken after the answer.
    const LINGER_BYTES: usize = 4 * 1024 * 1024;
    /// At most this long overall, and this long without a byte.
    const LINGER_TOTAL: Duration = Duration::from_secs(2);
    const LINGER_IDLE: Duration = Duration::from_millis(250);
    /// At most this many connections do it at once; the others close at once.
    const LINGER_MAX: usize = 32;

    pub(super) struct LingerListener {
        inner: TcpListener,
        slots: Arc<Semaphore>,
    }

    impl LingerListener {
        pub(super) fn new(inner: TcpListener) -> Self {
            LingerListener {
                inner,
                slots: Arc::new(Semaphore::new(LINGER_MAX)),
            }
        }
    }

    impl axum::serve::Listener for LingerListener {
        type Io = LingerStream;
        type Addr = std::net::SocketAddr;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
            let slots = self.slots.clone();
            (
                LingerStream {
                    io,
                    slots,
                    state: Close::Open,
                },
                addr,
            )
        }

        fn local_addr(&self) -> io::Result<Self::Addr> {
            self.inner.local_addr()
        }
    }

    enum Close {
        Open,
        Taking {
            _slot: OwnedSemaphorePermit,
            taken: usize,
            total: Pin<Box<Sleep>>,
            idle: Pin<Box<Sleep>>,
        },
        Closed,
    }

    pub(super) struct LingerStream {
        io: TcpStream,
        slots: Arc<Semaphore>,
        state: Close,
    }

    impl AsyncRead for LingerStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LingerStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            self.io.is_write_vectored()
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().io).poll_flush(cx)
        }

        /// Close the sending side, then take what the client still sends until it ends or a bound is reached.
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            loop {
                match &mut this.state {
                    Close::Open => {
                        let done = Pin::new(&mut this.io).poll_shutdown(cx);
                        match done {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.state = Close::Closed;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {}
                        }
                        this.state = match this.slots.clone().try_acquire_owned() {
                            Ok(slot) => Close::Taking {
                                _slot: slot,
                                taken: 0,
                                total: Box::pin(sleep(LINGER_TOTAL)),
                                idle: Box::pin(sleep(LINGER_IDLE)),
                            },
                            Err(_) => Close::Closed,
                        };
                    }
                    Close::Taking {
                        taken, total, idle, ..
                    } => {
                        if total.as_mut().poll(cx).is_ready() || idle.as_mut().poll(cx).is_ready() {
                            this.state = Close::Closed;
                            continue;
                        }
                        let mut space = [0u8; 16 * 1024];
                        let mut buf = ReadBuf::new(&mut space);
                        match Pin::new(&mut this.io).poll_read(cx, &mut buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                                *taken += buf.filled().len();
                                if *taken > LINGER_BYTES {
                                    this.state = Close::Closed;
                                } else {
                                    idle.as_mut().reset(Instant::now() + LINGER_IDLE);
                                }
                            }
                            // the client ended (or the connection failed): nothing is left unread
                            Poll::Ready(_) => this.state = Close::Closed,
                        }
                    }
                    Close::Closed => return Poll::Ready(Ok(())),
                }
            }
        }
    }
}
