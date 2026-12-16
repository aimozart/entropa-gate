//! The serverless ingest: the same operations over HTTP, for Cloud Run (one instance, one writer).
//! Access control is the platform's (private service, caller identity); the body is never echoed.

use crate::{
    export_built, log_council_with, log_evidence_with, log_with, shared_signer_for, snapshot,
    sync_witnesses_from_env, verify_council_with, verify_evidence_with, verify_with, Ledger,
    SharedSigner,
};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use std::path::PathBuf;
use std::sync::Arc;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// The node directory, the one-writer mutex and each ledger's signer, loaded once at start (a key that could not be
/// loaded answers every request of its ledger with the load error).
struct Node {
    dir: PathBuf,
    write: Arc<tokio::sync::Mutex<()>>,
    decisions: Result<SharedSigner, String>,
    evidence: Result<SharedSigner, String>,
    council: Result<SharedSigner, String>,
}

type Shared = Arc<Node>;

async fn decision(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    // the writer is held by the blocking write itself: a cancelled request does not free it before the write ends
    let guard = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let signer = s.decisions.clone();
    match tokio::task::spawn_blocking(move || {
        let _writer = guard;
        log_with(&dir, &*signer?, &body)
    })
    .await
    {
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

async fn evidence_post(State(s): State<Shared>, body: String) -> (StatusCode, String) {
    // the writer is held by the blocking write itself: a cancelled request does not free it before the write ends
    let guard = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let signer = s.evidence.clone();
    match tokio::task::spawn_blocking(move || {
        let _writer = guard;
        log_evidence_with(&dir, &*signer?, &body)
    })
    .await
    {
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
    // the writer is held by the blocking write itself: a cancelled request does not free it before the write ends
    let guard = s.write.clone().lock_owned().await;
    let dir = s.dir.clone();
    let signer = s.council.clone();
    match tokio::task::spawn_blocking(move || {
        let _writer = guard;
        log_council_with(&dir, &*signer?, &body)
    })
    .await
    {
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
        }))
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
    let app = router_with(
        dir.clone(),
        shared_signer_for(&dir, Ledger::Decisions),
        shared_signer_for(&dir, Ledger::Evidence),
        shared_signer_for(&dir, Ledger::Council),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "no runtime".to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
            .await
            .map_err(|_| "cannot bind".to_string())?;
        axum::serve(listener, app)
            .await
            .map_err(|_| "server stopped".to_string())
    })
}
