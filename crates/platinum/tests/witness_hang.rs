//! An export sends the ledger's latest checkpoint to the witnesses, but never while it holds the server's writer: with a
//! witness that accepts the connection and never answers, a write made while an export waits on it answers within a
//! second, and the export itself still answers (a witness being down never breaks an export). Fake witness on loopback,
//! synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_platinum::serve::router_with;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tower::ServiceExt;

const DEC: &str = r#"{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q","output":"a","run_id":"run-N","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}"#;

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

fn app(d: &std::path::Path) -> axum::Router {
    let key: SharedSigner = Arc::new(load_probe_for(d, Ledger::Decisions).unwrap().0);
    router_with(
        d.to_path_buf(),
        Ok(key),
        Err("no key".into()),
        Err("no key".into()),
    )
}

fn post(n: u32) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/decision")
        .header("content-type", "application/json")
        .body(Body::from(DEC.replace("run-N", &format!("run-{n}"))))
        .unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

async fn status(app: &axum::Router, r: Request<Body>) -> StatusCode {
    let resp = app.clone().oneshot(r).await.unwrap();
    let s = resp.status();
    let _ = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
    s
}

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// A witness that accepts every connection and never answers (the connections are kept open).
fn hung_witness() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut open = Vec::new();
        for s in l.incoming().flatten() {
            CONNECTIONS.fetch_add(1, Ordering::SeqCst);
            open.push(s);
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws1_a_write_does_not_wait_for_a_witness_that_never_answers() {
    std::env::set_var("WITNESS_URLS", hung_witness());
    let d = node("witness-hang-ws1");
    let app = app(&d);
    assert_eq!(status(&app, post(0)).await, StatusCode::OK);
    let a = app.clone();
    let export = tokio::spawn(async move { status(&a, get("/v1/export")).await });
    // the export is waiting on the witness
    for _ in 0..500 {
        if CONNECTIONS.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        CONNECTIONS.load(Ordering::SeqCst) > 0,
        "the export never reached the witness"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = Instant::now();
    assert_eq!(status(&app, post(1)).await, StatusCode::OK);
    let waited = t.elapsed();
    assert!(
        waited < Duration::from_millis(1000),
        "a write waited {waited:?} for an export whose witness never answers"
    );
    assert_eq!(
        export.await.unwrap(),
        StatusCode::OK,
        "the export broke on a witness that is down"
    );
}
