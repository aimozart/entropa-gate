//! The server's one writer: a request that is cancelled (client gone, platform timeout) keeps the writer until its write
//! has ended, so the next write waits instead of failing; verification and export run beside writes and stay correct.
//! Synthetic keys only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::body::Body;
use axum::http::{Request, StatusCode};
use entropa_core::{CheckpointSigner, Probe, SignError};
use entropa_platinum::serve::router_with;
use entropa_platinum::{init, load_probe_for, Ledger, SharedSigner};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

/// A signer that takes 400 ms per signature, so a write is still running when its request is cancelled.
struct Slow(Probe);
impl CheckpointSigner for Slow {
    fn algorithm(&self) -> &'static str {
        "ML-DSA-65"
    }
    fn pubkey_hex(&self) -> String {
        self.0.pubkey_hex()
    }
    fn try_sign_hex(&self, msg: &[u8]) -> Result<String, SignError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(self.0.sign_hex(msg))
    }
}

/// Makes every temporary directory name of this process unique, also for two calls in one clock tick.
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn node(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "serve-writer-{tag}-{}-{nanos}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    init(&d).unwrap();
    d
}

fn req(n: u32) -> String {
    format!(
        r#"{{"label":"nl_query","decision":"allow","reason":"guard_passed","input":"q{n}","output":"a","run_id":"run-{n}","provider":"vertex","model_id":"gemini-3.8-flash","input_tokens":1,"output_tokens":1,"cost_micro_usd":1}}"#
    )
}

fn post(body: String) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/decision")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

async fn text(r: axum::response::Response) -> (StatusCode, String) {
    let s = r.status();
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    (s, String::from_utf8_lossy(&b).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c1_a_cancelled_write_keeps_the_writer_until_it_ends_so_the_next_write_waits() {
    let d = node("c1");
    let slow: SharedSigner = Arc::new(Slow(load_probe_for(&d, Ledger::Decisions).unwrap().0));
    let app = router_with(d, Ok(slow), Err("no key".into()), Err("no key".into()));
    // the first write's request is dropped after 100 ms; its write goes on
    let first = tokio::time::timeout(
        Duration::from_millis(100),
        app.clone().oneshot(post(req(1))),
    )
    .await;
    assert!(
        first.is_err(),
        "the first request was meant to be cancelled"
    );
    let (code, body) = text(app.clone().oneshot(post(req(2))).await.unwrap()).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let (code, body) = text(app.oneshot(get("/v1/verify")).await.unwrap()).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.contains("records=2"), "{body}");
}

/// The fixed answer to a verify or export past the read limit (the only answer a read here may retry on).
const BUSY_BODY: &str = "{\"error\":\"too many reads at once, retry later\"}";
/// A read answered with exactly that is tried again, at most this many times and for at most this long in all.
const READ_TRIES: u32 = 300;
const READ_TIME: Duration = Duration::from_secs(30);

/// Send a verify or export; while it is answered 503 with exactly [`BUSY_BODY`], wait 20 ms and send it again (bounded by
/// [`READ_TRIES`] and [`READ_TIME`]). Any other answer is returned as it is, for the caller to check.
async fn read_retrying(app: axum::Router, path: &str) -> (StatusCode, String) {
    let start = std::time::Instant::now();
    for _ in 0..READ_TRIES {
        let (code, body) = text(app.clone().oneshot(get(path)).await.unwrap()).await;
        if !(code == StatusCode::SERVICE_UNAVAILABLE && body == BUSY_BODY) {
            return (code, body);
        }
        assert!(
            start.elapsed() < READ_TIME,
            "{path}: still refused as busy after {READ_TIME:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{path}: still refused as busy after {READ_TRIES} tries");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c2_verifies_and_exports_beside_writes_all_answer_correctly() {
    let d = node("c2");
    let key: SharedSigner = Arc::new(load_probe_for(&d, Ledger::Decisions).unwrap().0);
    let app = router_with(d, Ok(key), Err("no key".into()), Err("no key".into()));
    let mut tasks = Vec::new();
    for n in 0..8 {
        let a = app.clone();
        tasks.push(tokio::spawn(async move {
            text(a.oneshot(post(req(n))).await.unwrap()).await
        }));
        let a = app.clone();
        tasks.push(tokio::spawn(
            async move { read_retrying(a, "/v1/verify").await },
        ));
        let a = app.clone();
        tasks.push(tokio::spawn(
            async move { read_retrying(a, "/v1/export").await },
        ));
    }
    for t in tasks {
        let (code, body) = t.await.unwrap();
        assert_eq!(code, StatusCode::OK, "{body}");
    }
    let (_, body) = text(app.oneshot(get("/v1/verify")).await.unwrap()).await;
    assert!(body.contains("records=8"), "{body}");
}
