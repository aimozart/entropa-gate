//! The serverless ingest: the same operations over HTTP, for Cloud Run (one instance, one writer).
//! Access control is the platform's (private service, caller identity); the body is never echoed.

use crate::lease::{Lease, LeaseConfig, SystemClock};
use crate::lease_gcs::GcsStore;
use crate::{
    export_built, shared_signer_for, snapshot, sync_witnesses_from_env, verify_council_with,
    verify_evidence_with, verify_with, write_checked, Ledger, SharedSigner, WriteError,
};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower_http::timeout::RequestBodyTimeoutLayer;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// The node directory, the one-writer mutex and each ledger's signer, loaded once at start (a key that could not be
/// loaded answers every request of its ledger with the load error).
struct Node {
    dir: PathBuf,
    write: Arc<tokio::sync::Mutex<()>>,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    /// When set, a write starts only while this server holds the writer lease (checked under the writer).
    lease: Option<Arc<Lease>>,
}

type Shared = Arc<Node>;

/// Why a write did not run.
enum Refused {
    /// The writer lease is not held (another writer has it, or it could not be confirmed).
    NoLease,
    /// The request was refused; its text goes back to the caller.
    Request(String),
    /// The node failed (store, files, signer); its text goes to the operator's log only.
    Internal(String),
}

/// Run one write under the writer: the guard is moved into the blocking task, so a cancelled request does not free the
/// writer before its write ends; the lease is checked there too, right before the write.
async fn write_one(
    s: Shared,
    ledger: Ledger,
    signer: Result<SharedSigner, String>,
    body: String,
) -> (StatusCode, String) {
    let guard = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let lease = s.lease.clone();
    let done = tokio::task::spawn_blocking(move || {
        let _writer = guard;
        if let Some(l) = lease {
            if !l.may_write() {
                return Err(Refused::NoLease);
            }
        }
        let signer = signer.map_err(Refused::Internal)?;
        write_checked(&dir, ledger, &*signer, &body).map_err(|e| match e {
            WriteError::Request(m) => Refused::Request(m),
            WriteError::Node(m) => Refused::Internal(m),
        })
    })
    .await;
    match done {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(Refused::NoLease)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "{\"error\":\"no writer lease\"}".to_string(),
        ),
        Ok(Err(Refused::Request(e))) => (
            StatusCode::BAD_REQUEST,
            format!("{{\"error\":{}}}", serde_json::Value::String(e)),
        ),
        Ok(Err(Refused::Internal(e))) => {
            eprintln!("write failed: {e}");
            internal()
        }
        Err(_) => internal(),
    }
}

/// The fixed answer for a failure on the node's side: nothing about paths, keys or the store reaches the caller.
fn internal() -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "{\"error\":\"internal\"}".to_string(),
    )
}

async fn decision(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let signer = s.decisions.clone();
    write_one(s, Ledger::Decisions, signer, body).await
}

async fn evidence_post(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let signer = s.evidence.clone();
    write_one(s, Ledger::Evidence, signer, body).await
}

async fn verify_evidence_all(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .evidence
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        let snap = snapshot(&dir, "evidence-ledger");
        drop(writer);
        verify_evidence_with(snap?.dir(), &pubkey?)
    })
    .await
    {
        Ok(Ok(t)) => (StatusCode::OK, t),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_ai(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .decisions
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        // the witness sync writes into the ledger directory: under the writer
        sync_witnesses_from_env(&dir, "ledger")?;
        let snap = snapshot(&dir, "ledger");
        drop(writer);
        let (snap, pubkey) = (snap?, pubkey?);
        let verified = verify_with(snap.dir(), &pubkey)?;
        export_built(snap.dir(), "ledger", verified, &pubkey)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn council_post(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    let signer = s.council.clone();
    write_one(s, Ledger::Council, signer, body).await
}

async fn verify_council_all(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .council
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        let snap = snapshot(&dir, "council-ledger");
        drop(writer);
        verify_council_with(snap?.dir(), &pubkey?)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, v),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_co(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .council
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        // the witness sync writes into the ledger directory: under the writer
        sync_witnesses_from_env(&dir, "council-ledger")?;
        let snap = snapshot(&dir, "council-ledger");
        drop(writer);
        let (snap, pubkey) = (snap?, pubkey?);
        let verified = verify_council_with(snap.dir(), &pubkey)?;
        export_built(snap.dir(), "council-ledger", verified, &pubkey)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn export_ev(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .evidence
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        // the witness sync writes into the ledger directory: under the writer
        sync_witnesses_from_env(&dir, "evidence-ledger")?;
        let snap = snapshot(&dir, "evidence-ledger");
        drop(writer);
        let (snap, pubkey) = (snap?, pubkey?);
        let verified = verify_evidence_with(snap.dir(), &pubkey)?;
        export_built(snap.dir(), "evidence-ledger", verified, &pubkey)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, v.to_string()),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

async fn pubkey(State(s): State<Shared>) -> (StatusCode, String) {
    match &s.decisions {
        Ok(p) => (StatusCode::OK, p.pubkey_hex()),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "no key".to_string()),
    }
}

async fn verify_all(State(s): State<Shared>) -> (StatusCode, String) {
    // the writer is held only while the ledger is copied; the long replay reads the copy
    let writer = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let pubkey = s
        .decisions
        .as_ref()
        .map(|k| k.pubkey_hex())
        .map_err(Clone::clone);
    match tokio::task::spawn_blocking(move || {
        let snap = snapshot(&dir, "ledger");
        drop(writer);
        verify_with(snap?.dir(), &pubkey?)
    })
    .await
    {
        Ok(Ok(t)) => (StatusCode::OK, t),
        Ok(Err(e)) => (StatusCode::CONFLICT, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal".to_string()),
    }
}

/// The service's routes over the node directory `dir`, signing with the given signers (a server loads them once, at
/// start; a ledger whose signer could not be loaded answers each of its requests with the load error).
pub fn router_with(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
) -> Router {
    router_with_lease(dir, decisions, evidence, council, None)
}

/// As [`router_with`], and with a writer lease every write must hold (503 while it is not held; reads still answer).
pub fn router_with_lease(
    dir: PathBuf,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
    lease: Option<Arc<Lease>>,
) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/decision", post(decision))
        .route("/v1/verify", get(verify_all))
        .route("/v1/pubkey", get(pubkey))
        .route("/v1/evidence", post(evidence_post))
        .route("/v1/evidence/verify", get(verify_evidence_all))
        .route("/v1/export", get(export_ai))
        .route("/v1/evidence/export", get(export_ev))
        .route("/v1/council", post(council_post))
        .route("/v1/council/verify", get(verify_council_all))
        .route("/v1/council/export", get(export_co))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(Node {
            decisions,
            evidence,
            council,
            write: Arc::new(tokio::sync::Mutex::new(())),
            dir,
            lease,
        }))
}

/// The writer lease's object in the bucket, and how long a lease lasts and how much must be left to write.
pub const LEASE_OBJECT: &str = "ledger/writer-lease";
/// Lease timing: 30 s from the last renewal, writes stop with 10 s left; renewed every 10 s.
pub const LEASE: LeaseConfig = LeaseConfig {
    ttl: 30,
    margin: 10,
};
const LEASE_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// The writer lease from the settings: PLATINUM_LEASE_BUCKET unset or empty means none (one machine, where the operating
/// system's lock is enough); otherwise a lease on that bucket under a fresh random holder id, not yet held.
pub fn lease_from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Option<Arc<Lease>>, String> {
    let Some(bucket) = get("PLATINUM_LEASE_BUCKET")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let store = GcsStore::new(&bucket)?;
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).map_err(|_| "no random holder id".to_string())?;
    Ok(Some(Arc::new(Lease::new(
        Arc::new(store),
        Arc::new(SystemClock),
        LEASE_OBJECT,
        &hex::encode(id),
        LEASE,
    ))))
}

/// Keep the lease: take it when free, renew it while held, on a thread of its own (the store calls block).
fn keep_lease(lease: Arc<Lease>) {
    std::thread::spawn(move || loop {
        if let Err(e) = lease.tick() {
            eprintln!("writer lease: {e}");
        }
        std::thread::sleep(LEASE_TICK);
    });
}

/// Serve until the process is stopped. A stale `.lock` left by a crashed instance is cleared first:
/// the service runs with one instance, so no other writer exists.
pub fn run(dir: PathBuf) -> Result<(), String> {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(8080);
    // loopback unless told otherwise: the deploy script sets BIND=0.0.0.0 itself
    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    let limits = Limits::from_env();
    let lease = lease_from_vars(|k| std::env::var(k).ok())?;
    if let Some(l) = &lease {
        keep_lease(l.clone());
    }
    let app = router_with_lease(
        dir.clone(),
        shared_signer_for(&dir, Ledger::Decisions),
        shared_signer_for(&dir, Ledger::Evidence),
        shared_signer_for(&dir, Ledger::Council),
        lease,
    )
    .layer(RequestBodyTimeoutLayer::new(limits.body));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "no runtime".to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
            .await
            .map_err(|_| "cannot bind".to_string())?;
        let addr = listener
            .local_addr()
            .map_err(|_| "cannot bind".to_string())?;
        eprintln!("listening on {addr}");
        serve_limited(listener, app, &limits).await
    })
}

/// The server's connection limits, each settable for tests and operators (a value that is not a positive whole number
/// keeps the default).
struct Limits {
    /// A client must send a request's whole header block within this (PLATINUM_HEADER_TIMEOUT_SECS, default 10).
    header: Duration,
    /// A request body must arrive within this (PLATINUM_BODY_TIMEOUT_SECS, default 30).
    body: Duration,
    /// At most this many connections are served at once; more wait to be accepted (PLATINUM_MAX_CONNECTIONS, default 64).
    max_connections: usize,
}

impl Limits {
    fn from_env() -> Self {
        let num = |k: &str, default: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .unwrap_or(default)
        };
        Limits {
            header: Duration::from_secs(num("PLATINUM_HEADER_TIMEOUT_SECS", 10)),
            body: Duration::from_secs(num("PLATINUM_BODY_TIMEOUT_SECS", 30)),
            max_connections: usize::try_from(num("PLATINUM_MAX_CONNECTIONS", 64)).unwrap_or(64),
        }
    }
}

/// Accept connections while a slot is free and serve each over HTTP/1 with a timer, so the header timeout applies.
async fn serve_limited(
    listener: tokio::net::TcpListener,
    app: Router,
    limits: &Limits,
) -> Result<(), String> {
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "server stopped".to_string())?;
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(_) => {
                // out of file handles and the like: wait a moment rather than spin
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let service = TowerToHyperService::new(app.clone());
        let header = limits.header;
        tokio::spawn(async move {
            let _slot = slot;
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
