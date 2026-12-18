//! Two exports at once send the checkpoint to the witnesses once: while one export waits on a slow witness, a write goes
//! through and a second export answers without asking the witnesses again (it carries the statements already kept: never
//! a wrong one, at worst fewer than possible). Fake witness on loopback, synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::Probe;
use entropa_platinum::serve::router_with;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use entropa_witness::{statement_canonical_bytes, statement_digest, StatementFields};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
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

static COSIGNS: AtomicUsize = AtomicUsize::new(0);

fn witness_key() -> Probe {
    Probe::from_signing_key_hex(&"c6".repeat(32)).unwrap()
}

/// A faithful statement for the cosign request `req`, signed by the witness key.
fn faithful(req: &Value) -> String {
    let cp = &req["checkpoint"];
    let f = StatementFields {
        log_id: req["log_id"].as_str().unwrap().to_string(),
        size: cp["size"].as_u64().unwrap(),
        root: cp["root"].as_str().unwrap().to_string(),
        log_timestamp: cp["timestamp"].as_u64().unwrap(),
        witness_time: 1_900_000_000,
        previous_size: 0,
        previous_root: entropa_witness::NO_PREVIOUS_ROOT.to_string(),
        witness_pubkey: witness_key().pubkey_hex(),
    };
    let canonical = statement_canonical_bytes(&f);
    let sig = witness_key().sign_hex(&statement_digest(&canonical));
    let mut v: serde_json::Map<String, Value> = serde_json::from_slice(&canonical).unwrap();
    v.insert("sig".into(), Value::String(sig));
    Value::Object(v).to_string()
}

/// A witness that answers its key at once and each cosign request faithfully after 1.5 s, counting cosign requests.
fn slow_witness() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                r.read_line(&mut first).unwrap();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).unwrap();
                let out = if first.starts_with("GET /v1/pubkey") {
                    witness_key().pubkey_hex()
                } else {
                    COSIGNS.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(1500));
                    faithful(&serde_json::from_slice(&body).unwrap())
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws4_two_exports_at_once_ask_the_witnesses_once_and_both_answer() {
    std::env::set_var("WITNESS_URLS", slow_witness());
    let d = node("witness-single-ws4");
    let app = app(&d);
    assert_eq!(status(&app, post(0)).await, StatusCode::OK);
    let a = app.clone();
    let first = tokio::spawn(async move { status(&a, get("/v1/export")).await });
    for _ in 0..500 {
        if COSIGNS.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        COSIGNS.load(Ordering::SeqCst),
        1,
        "the first export never asked the witness"
    );
    // while the first export waits on the witness: a write, then a second export
    let a = app.clone();
    let write = tokio::spawn(async move { status(&a, post(1)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let a = app.clone();
    let second = tokio::spawn(async move { status(&a, get("/v1/export")).await });
    assert_eq!(write.await.unwrap(), StatusCode::OK);
    assert_eq!(first.await.unwrap(), StatusCode::OK);
    assert_eq!(second.await.unwrap(), StatusCode::OK);
    assert_eq!(
        COSIGNS.load(Ordering::SeqCst),
        1,
        "the witness was asked by both exports"
    );
}
